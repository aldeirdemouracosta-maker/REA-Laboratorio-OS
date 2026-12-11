package rules

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

type evalCtx struct {
	size int64
	r    io.ReaderAt
	hits map[string][]int64 // string id -> match offsets
}

func (c *evalCtx) count(id string) int64 { return int64(len(c.hits[id])) }

type lexer struct {
	toks []string
	i    int
}

func lex(src string) ([]string, error) {
	var out []string
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '$' || c == '#':
			j := i + 1
			for j < len(src) && (isIdent(src[j]) || src[j] == '*') {
				j++
			}
			out = append(out, src[i:j])
			i = j
		case isIdent(c):
			j := i
			for j < len(src) && isIdent(src[j]) {
				j++
			}
			out = append(out, src[i:j])
			i = j
		case strings.ContainsRune("()=!<>,", rune(c)):
			if i+1 < len(src) && src[i+1] == '=' && strings.ContainsRune("=!<>", rune(c)) {
				out = append(out, src[i:i+2])
				i += 2
			} else {
				out = append(out, string(c))
				i++
			}
		default:
			return nil, fmt.Errorf("unexpected character %q in condition", string(c))
		}
	}
	return out, nil
}

type condParser struct {
	lexer
	rule *Rule
}

func (p *condParser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}
func (p *condParser) next() string { t := p.peek(); p.i++; return t }

func compileCond(src string, r *Rule) (func(*evalCtx) int64, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &condParser{lexer: lexer{toks: toks}, rule: r}
	f, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.i != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.peek())
	}
	return f, nil
}

type fn = func(*evalCtx) int64

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (p *condParser) or() (fn, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek() == "or" {
		p.next()
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		a, b := l, r
		l = func(c *evalCtx) int64 { return b2i(a(c) != 0 || b(c) != 0) }
	}
	return l, nil
}

func (p *condParser) and() (fn, error) {
	l, err := p.not()
	if err != nil {
		return nil, err
	}
	for p.peek() == "and" {
		p.next()
		r, err := p.not()
		if err != nil {
			return nil, err
		}
		a, b := l, r
		l = func(c *evalCtx) int64 { return b2i(a(c) != 0 && b(c) != 0) }
	}
	return l, nil
}

func (p *condParser) not() (fn, error) {
	if p.peek() == "not" {
		p.next()
		x, err := p.not()
		if err != nil {
			return nil, err
		}
		return func(c *evalCtx) int64 { return b2i(x(c) == 0) }, nil
	}
	return p.cmp()
}

func (p *condParser) cmp() (fn, error) {
	l, err := p.value()
	if err != nil {
		return nil, err
	}
	op := p.peek()
	switch op {
	case "==", "!=", "<", ">", "<=", ">=":
		p.next()
		r, err := p.value()
		if err != nil {
			return nil, err
		}
		return func(c *evalCtx) int64 {
			a, b := l(c), r(c)
			switch op {
			case "==":
				return b2i(a == b)
			case "!=":
				return b2i(a != b)
			case "<":
				return b2i(a < b)
			case ">":
				return b2i(a > b)
			case "<=":
				return b2i(a <= b)
			}
			return b2i(a >= b)
		}, nil
	}
	return l, nil
}

func (p *condParser) hasString(id string) bool {
	for _, d := range p.rule.Strings {
		if d.ID == id {
			return true
		}
	}
	return false
}

func (p *condParser) ids(set string) ([]string, error) {
	var out []string
	for _, d := range p.rule.Strings {
		if set == "them" || set == "$*" || (strings.HasSuffix(set, "*") && strings.HasPrefix("$"+d.ID, set[:len(set)-1])) || set == "$"+d.ID {
			out = append(out, d.ID)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no strings match %q", set)
	}
	return out, nil
}

func (p *condParser) value() (fn, error) {
	t := p.next()
	switch {
	case t == "":
		return nil, fmt.Errorf("unexpected end of condition")
	case t == "(":
		f, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("missing ')'")
		}
		return f, nil
	case t == "true":
		return func(*evalCtx) int64 { return 1 }, nil
	case t == "false":
		return func(*evalCtx) int64 { return 0 }, nil
	case t == "filesize":
		return func(c *evalCtx) int64 { return c.size }, nil
	case t[0] == '#':
		id := t[1:]
		if !p.hasString(id) {
			return nil, fmt.Errorf("unknown string $%s", id)
		}
		return func(c *evalCtx) int64 { return c.count(id) }, nil
	case t[0] == '$' && !strings.HasSuffix(t, "*"):
		id := t[1:]
		if !p.hasString(id) {
			return nil, fmt.Errorf("unknown string $%s", id)
		}
		if p.peek() == "at" {
			p.next()
			off, err := p.value()
			if err != nil {
				return nil, err
			}
			return func(c *evalCtx) int64 {
				o := off(c)
				for _, h := range c.hits[id] {
					if h == o {
						return 1
					}
				}
				return 0
			}, nil
		}
		return func(c *evalCtx) int64 { return b2i(c.count(id) > 0) }, nil
	case t == "any" || t == "all" || t == "none" || isNumber(t) && p.peek() == "of":
		if p.peek() != "of" {
			break
		}
		p.next()
		var set []string
		var err error
		if p.peek() == "(" {
			p.next()
			var names []string
			for {
				names = append(names, p.next())
				if p.peek() == "," {
					p.next()
					continue
				}
				if p.next() != ")" {
					return nil, fmt.Errorf("bad string set")
				}
				break
			}
			for _, n := range names {
				ids, e := p.ids(n)
				if e != nil {
					return nil, e
				}
				set = append(set, ids...)
			}
		} else if set, err = p.ids(p.next()); err != nil {
			return nil, err
		}
		need := int64(1)
		switch t {
		case "all":
			need = int64(len(set))
		case "none":
			need = 0
		case "any":
		default:
			need, _ = parseNum(t)
		}
		return func(c *evalCtx) int64 {
			var n int64
			for _, id := range set {
				if c.count(id) > 0 {
					n++
				}
			}
			if t == "none" {
				return b2i(n == 0)
			}
			return b2i(n >= need)
		}, nil
	case strings.HasPrefix(t, "uint") || strings.HasPrefix(t, "int"):
		return p.intRead(t)
	case isNumber(t):
		n, err := parseNum(t)
		if err != nil {
			return nil, err
		}
		return func(*evalCtx) int64 { return n }, nil
	}
	return nil, fmt.Errorf("unexpected %q in condition", t)
}

func isNumber(t string) bool { return t != "" && t[0] >= '0' && t[0] <= '9' }

func parseNum(t string) (int64, error) {
	mult := int64(1)
	switch {
	case strings.HasSuffix(t, "KB"):
		mult, t = 1<<10, strings.TrimSuffix(t, "KB")
	case strings.HasSuffix(t, "MB"):
		mult, t = 1<<20, strings.TrimSuffix(t, "MB")
	}
	v, err := strconv.ParseInt(t, 0, 64)
	return v * mult, err
}

func (p *condParser) intRead(name string) (fn, error) {
	var size int
	var big, signed bool
	n := name
	if strings.HasPrefix(n, "int") {
		signed, n = true, n[3:]
	} else {
		n = n[4:]
	}
	if strings.HasSuffix(n, "be") {
		big, n = true, strings.TrimSuffix(n, "be")
	}
	switch n {
	case "8":
		size = 1
	case "16":
		size = 2
	case "32":
		size = 4
	default:
		return nil, fmt.Errorf("unknown function %s", name)
	}
	if p.next() != "(" {
		return nil, fmt.Errorf("%s needs '('", name)
	}
	off, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.next() != ")" {
		return nil, fmt.Errorf("%s: missing ')'", name)
	}
	return func(c *evalCtx) int64 {
		o := off(c)
		if o < 0 || o+int64(size) > c.size {
			return -1 << 62 // out of range never equals a real value
		}
		b := make([]byte, size)
		if _, err := c.r.ReadAt(b, o); err != nil && err != io.EOF {
			return -1 << 62
		}
		var v uint64
		for i := 0; i < size; i++ {
			if big {
				v = v<<8 | uint64(b[i])
			} else {
				v |= uint64(b[i]) << (8 * i)
			}
		}
		if signed {
			shift := uint(64 - 8*size)
			return int64(v<<shift) >> shift
		}
		return int64(v)
	}, nil
}
