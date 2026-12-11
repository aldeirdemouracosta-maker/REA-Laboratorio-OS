// Package rules is a small YARA-compatible rule engine (a documented subset)
// in pure Go: text/hex/regex strings with nocase/wide/ascii/fullword, and
// conditions with and/or/not, comparisons, filesize, #counts, uintN(off),
// "$a at N" and "any/all/N of (...)". Rules are data: they only read bytes.
package rules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type strKind int

const (
	kText strKind = iota
	kHex
	kRegex
)

type hexTok struct {
	kind     int // 0 byte, 1 wildcard, 2 jump
	b        byte
	min, max int
}

// StrDef is one "$id = ..." definition.
type StrDef struct {
	ID                            string
	kind                          strKind
	text                          []byte
	hex                           []hexTok
	re                            *regexp.Regexp
	nocase, wide, ascii, fullword bool
}

// Rule is a compiled rule.
type Rule struct {
	Name    string
	Tags    []string
	Meta    map[string]string
	Strings []*StrDef
	cond    func(*evalCtx) int64
}

// RuleSet is a collection of compiled rules.
type RuleSet struct{ Rules []*Rule }

type parser struct {
	s   string
	pos int
}

func (p *parser) errf(f string, a ...any) error {
	line := 1 + strings.Count(p.s[:min(p.pos, len(p.s))], "\n")
	return fmt.Errorf("rules: line %d: %s", line, fmt.Sprintf(f, a...))
}

func (p *parser) skip() {
	for p.pos < len(p.s) {
		switch {
		case strings.ContainsRune(" \t\r\n", rune(p.s[p.pos])):
			p.pos++
		case strings.HasPrefix(p.s[p.pos:], "//"):
			for p.pos < len(p.s) && p.s[p.pos] != '\n' {
				p.pos++
			}
		case strings.HasPrefix(p.s[p.pos:], "/*"):
			e := strings.Index(p.s[p.pos+2:], "*/")
			if e < 0 {
				p.pos = len(p.s)
			} else {
				p.pos += e + 4
			}
		default:
			return
		}
	}
}

func isIdent(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func (p *parser) ident() string {
	p.skip()
	st := p.pos
	for p.pos < len(p.s) && isIdent(p.s[p.pos]) {
		p.pos++
	}
	return p.s[st:p.pos]
}

func (p *parser) peekIdent() string { save := p.pos; id := p.ident(); p.pos = save; return id }

func (p *parser) accept(c byte) bool {
	p.skip()
	if p.pos < len(p.s) && p.s[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expect(c byte) error {
	if !p.accept(c) {
		return p.errf("expected %q", string(c))
	}
	return nil
}

// Parse compiles YARA-subset source into a RuleSet.
func Parse(src string) (*RuleSet, error) {
	p := &parser{s: src}
	rs := &RuleSet{}
	for {
		p.skip()
		if p.pos >= len(p.s) {
			return rs, nil
		}
		if kw := p.ident(); kw != "rule" {
			return nil, p.errf("expected 'rule', got %q", kw)
		}
		r, err := p.rule()
		if err != nil {
			return nil, err
		}
		rs.Rules = append(rs.Rules, r)
	}
}

func (p *parser) rule() (*Rule, error) {
	r := &Rule{Name: p.ident(), Meta: map[string]string{}}
	if r.Name == "" {
		return nil, p.errf("rule needs a name")
	}
	if p.accept(':') {
		for {
			p.skip()
			if p.pos < len(p.s) && p.s[p.pos] == '{' {
				break
			}
			t := p.ident()
			if t == "" {
				return nil, p.errf("bad tag list")
			}
			r.Tags = append(r.Tags, t)
		}
	}
	if err := p.expect('{'); err != nil {
		return nil, err
	}
	var condSrc string
	for {
		p.skip()
		if p.accept('}') {
			break
		}
		sec := p.ident()
		if !p.accept(':') {
			return nil, p.errf("expected section (meta:, strings:, condition:), got %q", sec)
		}
		switch sec {
		case "meta":
			if err := p.meta(r); err != nil {
				return nil, err
			}
		case "strings":
			if err := p.strs(r); err != nil {
				return nil, err
			}
		case "condition":
			st := p.pos
			end, err := p.findRuleEnd()
			if err != nil {
				return nil, err
			}
			condSrc = p.s[st:end]
			p.pos = end
		default:
			return nil, p.errf("unknown section %q", sec)
		}
	}
	if strings.TrimSpace(condSrc) == "" {
		return nil, fmt.Errorf("rules: rule %s has no condition", r.Name)
	}
	var err error
	if r.cond, err = compileCond(condSrc, r); err != nil {
		return nil, fmt.Errorf("rules: rule %s: %w", r.Name, err)
	}
	return r, nil
}

// findRuleEnd returns the index of the '}' closing the rule, skipping quoted text.
func (p *parser) findRuleEnd() (int, error) {
	i := p.pos
	for i < len(p.s) {
		switch p.s[i] {
		case '"':
			i++
			for i < len(p.s) && p.s[i] != '"' {
				if p.s[i] == '\\' {
					i++
				}
				i++
			}
		case '}':
			return i, nil
		}
		i++
	}
	return 0, p.errf("unterminated rule")
}

func (p *parser) meta(r *Rule) error {
	for {
		p.skip()
		save := p.pos
		key := p.ident()
		if key == "" || key == "strings" || key == "condition" {
			p.pos = save
			return nil
		}
		if !p.accept('=') {
			return p.errf("meta: expected '=' after %q", key)
		}
		p.skip()
		if p.pos < len(p.s) && p.s[p.pos] == '"' {
			s, err := p.quoted()
			if err != nil {
				return err
			}
			r.Meta[key] = string(s)
		} else {
			r.Meta[key] = p.ident()
		}
	}
}

func (p *parser) quoted() ([]byte, error) {
	if p.s[p.pos] != '"' {
		return nil, p.errf("expected string literal")
	}
	p.pos++
	var out []byte
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '"':
			p.pos++
			return out, nil
		case c == '\\' && p.pos+1 < len(p.s):
			p.pos++
			switch e := p.s[p.pos]; e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case '"', '\\':
				out = append(out, e)
			case 'x':
				if p.pos+2 >= len(p.s) {
					return nil, p.errf("bad \\x escape")
				}
				v, err := strconv.ParseUint(p.s[p.pos+1:p.pos+3], 16, 8)
				if err != nil {
					return nil, p.errf("bad \\x escape")
				}
				out = append(out, byte(v))
				p.pos += 2
			default:
				return nil, p.errf("unknown escape \\%c", e)
			}
			p.pos++
		default:
			out = append(out, c)
			p.pos++
		}
	}
	return nil, p.errf("unterminated string")
}

func (p *parser) strs(r *Rule) error {
	for {
		p.skip()
		if p.pos >= len(p.s) || p.s[p.pos] != '$' {
			return nil
		}
		p.pos++
		d := &StrDef{ID: p.ident()}
		if d.ID == "" {
			return p.errf("anonymous strings are not supported")
		}
		for _, o := range r.Strings {
			if o.ID == d.ID {
				return p.errf("duplicate string $%s", d.ID)
			}
		}
		if err := p.expect('='); err != nil {
			return err
		}
		p.skip()
		if p.pos >= len(p.s) {
			return p.errf("unexpected end")
		}
		switch p.s[p.pos] {
		case '"':
			t, err := p.quoted()
			if err != nil {
				return err
			}
			if len(t) == 0 {
				return p.errf("empty string $%s", d.ID)
			}
			d.kind, d.text = kText, t
		case '{':
			end := strings.IndexByte(p.s[p.pos:], '}')
			if end < 0 {
				return p.errf("unterminated hex string")
			}
			toks, err := parseHex(p.s[p.pos+1 : p.pos+end])
			if err != nil {
				return p.errf("$%s: %v", d.ID, err)
			}
			d.kind, d.hex = kHex, toks
			p.pos += end + 1
		case '/':
			j := p.pos + 1
			for j < len(p.s) && p.s[j] != '/' {
				if p.s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(p.s) {
				return p.errf("unterminated regex")
			}
			pat := p.s[p.pos+1 : j]
			p.pos = j + 1
			flags := ""
			for p.pos < len(p.s) && (p.s[p.pos] == 'i' || p.s[p.pos] == 's') {
				flags += string(p.s[p.pos])
				p.pos++
			}
			re, err := regexp.Compile("(?s" + flags + ")" + pat)
			if err != nil {
				return p.errf("$%s: %v", d.ID, err)
			}
			d.kind, d.re = kRegex, re
		default:
			return p.errf("$%s: expected string, {hex} or /regex/", d.ID)
		}
		for {
			save := p.pos
			switch m := p.ident(); m {
			case "nocase":
				d.nocase = true
			case "wide":
				d.wide = true
			case "ascii":
				d.ascii = true
			case "fullword":
				d.fullword = true
			default:
				p.pos = save
				goto done
			}
		}
	done:
		if d.kind == kText && !d.wide {
			d.ascii = true
		}
		r.Strings = append(r.Strings, d)
	}
}

func parseHex(s string) ([]hexTok, error) {
	var out []hexTok
	f := strings.Fields(strings.NewReplacer("[", " [", "]", "] ").Replace(s))
	for _, t := range f {
		switch {
		case t == "??":
			out = append(out, hexTok{kind: 1})
		case strings.HasPrefix(t, "["):
			in := strings.Trim(t, "[]")
			lo, hi := in, in
			if k := strings.IndexByte(in, '-'); k >= 0 {
				lo, hi = in[:k], in[k+1:]
			}
			a, e1 := strconv.Atoi(lo)
			b, e2 := strconv.Atoi(hi)
			if e1 != nil || e2 != nil || a < 0 || b < a || b > 256 {
				return nil, fmt.Errorf("bad jump %q (max 256)", t)
			}
			out = append(out, hexTok{kind: 2, min: a, max: b})
		case len(t) == 2:
			v, err := strconv.ParseUint(t, 16, 8)
			if err != nil {
				return nil, fmt.Errorf("bad hex byte %q", t)
			}
			out = append(out, hexTok{b: byte(v)})
		default:
			return nil, fmt.Errorf("bad hex token %q (alternatives/nibbles are not supported)", t)
		}
	}
	if len(out) == 0 || out[0].kind != 0 {
		return nil, fmt.Errorf("hex string must start with a literal byte")
	}
	return out, nil
}
