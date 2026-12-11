package rules

import (
	"bytes"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed builtin/*.yar
var builtinFS embed.FS

const (
	chunk       = 16 << 20
	overlap     = 64 << 10
	maxOffsets  = 2000
	maxShownOff = 5
)

// Match is a rule that fired.
type Match struct {
	Rule        string             `json:"rule"`
	Tags        []string           `json:"tags,omitempty"`
	Description string             `json:"description,omitempty"`
	Severity    string             `json:"severity"`
	Strings     map[string][]int64 `json:"strings,omitempty"` // first offsets per string id
}

// Builtin loads the rules shipped with REA Core.
func Builtin() (*RuleSet, error) {
	rs := &RuleSet{}
	err := fs.WalkDir(builtinFS, "builtin", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := builtinFS.ReadFile(p)
		if err != nil {
			return err
		}
		sub, err := Parse(string(b))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		rs.Rules = append(rs.Rules, sub.Rules...)
		return nil
	})
	return rs, err
}

// LoadDir parses every *.yar / *.rea in dir (non-recursive).
func LoadDir(dir string) (*RuleSet, error) {
	rs := &RuleSet{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		ext := filepath.Ext(e.Name())
		if e.IsDir() || (ext != ".yar" && ext != ".yara" && ext != ".rea") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		sub, err := Parse(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		rs.Rules = append(rs.Rules, sub.Rules...)
	}
	return rs, nil
}

// Merge appends other's rules.
func (rs *RuleSet) Merge(o *RuleSet) { rs.Rules = append(rs.Rules, o.Rules...) }

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		out[i] = c
	}
	return out
}

func wideOf(b []byte) []byte {
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

func isWordByte(c byte) bool { return isIdent(c) }

// find appends the absolute offsets at which d matches inside data
// (data starts at file offset base; only starts < limit are kept).
func (d *StrDef) find(data, lower []byte, base int64, limit int, out *[]int64) {
	add := func(pos int) {
		if pos < limit && len(*out) < maxOffsets {
			*out = append(*out, base+int64(pos))
		}
	}
	switch d.kind {
	case kText:
		var pats [][]byte
		if d.ascii {
			pats = append(pats, d.text)
		}
		if d.wide {
			pats = append(pats, wideOf(d.text))
		}
		for _, pat := range pats {
			hay := data
			if d.nocase {
				hay, pat = lower, asciiLower(pat)
			}
			for from := 0; from < len(hay); {
				k := bytes.Index(hay[from:], pat)
				if k < 0 {
					break
				}
				pos := from + k
				from = pos + 1
				if pos >= limit {
					break
				}
				if d.fullword {
					if pos > 0 && isWordByte(data[pos-1]) {
						continue
					}
					if e := pos + len(pat); e < len(data) && isWordByte(data[e]) {
						continue
					}
				}
				add(pos)
			}
		}
	case kHex:
		first := d.hex[0].b
		for from := 0; from < len(data); {
			k := bytes.IndexByte(data[from:], first)
			if k < 0 {
				break
			}
			pos := from + k
			from = pos + 1
			if pos >= limit {
				break
			}
			if matchHex(d.hex, data, pos, 0) {
				add(pos)
			}
		}
	case kRegex:
		for _, m := range d.re.FindAllIndex(data, maxOffsets) {
			add(m[0])
		}
	}
}

func matchHex(toks []hexTok, data []byte, pos, ti int) bool {
	for ti < len(toks) {
		t := toks[ti]
		switch t.kind {
		case 0:
			if pos >= len(data) || data[pos] != t.b {
				return false
			}
			pos++
		case 1:
			if pos >= len(data) {
				return false
			}
			pos++
		case 2:
			for n := t.min; n <= t.max; n++ {
				if pos+n <= len(data) && matchHex(toks, data, pos+n, ti+1) {
					return true
				}
			}
			return false
		}
		ti++
	}
	return true
}

// Scan evaluates every rule against the content of r.
func (rs *RuleSet) Scan(r io.ReaderAt, size int64) ([]Match, error) {
	hits := map[string]map[string][]int64{} // rule -> id -> offsets
	for _, rule := range rs.Rules {
		hits[rule.Name] = map[string][]int64{}
	}
	needLower := false
	for _, rule := range rs.Rules {
		for _, d := range rule.Strings {
			needLower = needLower || (d.kind == kText && d.nocase)
		}
	}
	buf := make([]byte, chunk+overlap)
	for base := int64(0); base < size || (size == 0 && base == 0); base += chunk {
		n, err := r.ReadAt(buf, base)
		if err != nil && err != io.EOF {
			return nil, err
		}
		data := buf[:n]
		limit := n
		if base+int64(n) < size {
			limit = chunk
		}
		var lower []byte
		if needLower {
			lower = asciiLower(data)
		}
		for _, rule := range rs.Rules {
			for _, d := range rule.Strings {
				var offs []int64
				d.find(data, lower, base, limit, &offs)
				if len(offs) > 0 {
					h := hits[rule.Name]
					if len(h[d.ID])+len(offs) > maxOffsets {
						offs = offs[:maxOffsets-len(h[d.ID])]
					}
					h[d.ID] = append(h[d.ID], offs...)
				}
			}
		}
		if size == 0 {
			break
		}
	}
	var out []Match
	for _, rule := range rs.Rules {
		ctx := &evalCtx{size: size, r: r, hits: hits[rule.Name]}
		if rule.cond(ctx) == 0 {
			continue
		}
		m := Match{Rule: rule.Name, Tags: rule.Tags, Description: rule.Meta["description"], Severity: rule.Meta["severity"], Strings: map[string][]int64{}}
		if m.Severity == "" {
			m.Severity = "info"
		}
		for id, offs := range ctx.hits {
			sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
			if len(offs) > maxShownOff {
				offs = offs[:maxShownOff]
			}
			m.Strings[id] = offs
		}
		out = append(out, m)
	}
	return out, nil
}

// Describe lists rule names for `rea rules list`.
func (rs *RuleSet) Describe() string {
	var b strings.Builder
	for _, r := range rs.Rules {
		fmt.Fprintf(&b, "%-40s %-7s %s\n", r.Name, r.Meta["severity"], r.Meta["description"])
	}
	return b.String()
}
