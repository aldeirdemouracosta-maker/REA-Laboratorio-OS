package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// A tiny, dependency-free PDF writer: A4, base-14 fonts (Helvetica-Bold for
// headings, Courier for body), WinAnsi text. No scripts, no forms, no external
// references, no embedded files. Characters outside Latin-1 print as '?'.

const (
	pdfW, pdfH = 595.0, 842.0
	pdfMargin  = 48.0
	bodySize   = 9.0
	bodyLead   = 11.5
	maxCols    = 90 // (595-96)/5.4 = 92 columns, minus a margin of safety
)

type pdfLine struct {
	text string
	font string // F1 body, F2 heading
	size float64
	gap  float64 // extra space before
}

func latin1(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r < 32 || r == 127:
			b.WriteByte('?')
		case r <= 0xFF:
			b.WriteByte(byte(r))
		case r == '—' || r == '–':
			b.WriteByte('-')
		case r == '“' || r == '”':
			b.WriteByte('"')
		case r == '‘' || r == '’':
			b.WriteByte('\'')
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func pdfEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`).Replace(s)
}

// wrap hard-wraps s to width columns (rune-aware), with a hanging indent.
func wrap(s string, width int, indent string) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		para = strings.TrimRight(para, "\r")
		first := true
		for {
			prefix := ""
			if !first {
				prefix = indent
			}
			room := width - utf8.RuneCountInString(prefix)
			if room < 10 {
				room = 10
			}
			if utf8.RuneCountInString(para) <= room {
				out = append(out, prefix+para)
				break
			}
			rs := []rune(para)
			cut := room
			for i := room; i > room/2; i-- {
				if rs[i-1] == ' ' {
					cut = i
					break
				}
			}
			out = append(out, prefix+strings.TrimRight(string(rs[:cut]), " "))
			para = strings.TrimLeft(string(rs[cut:]), " ")
			first = false
		}
	}
	return out
}

func (r *Report) pdfLines(l string) []pdfLine {
	var ls []pdfLine
	for _, k := range r.Blocks(l) {
		switch k.Kind {
		case "h1":
			for _, t := range wrap(k.Text, 48, "") {
				ls = append(ls, pdfLine{t, "F2", 16, 0})
			}
		case "h2":
			for i, t := range wrap(k.Text, 70, "") {
				g := 0.0
				if i == 0 {
					g = 8
				}
				ls = append(ls, pdfLine{t, "F2", 12, g})
			}
		case "p":
			for _, t := range wrap(k.Text, maxCols, "") {
				ls = append(ls, pdfLine{t, "F1", bodySize, 0})
			}
		case "list":
			for _, it := range k.Items {
				for i, t := range wrap("- "+it, maxCols, "  ") {
					_ = i
					ls = append(ls, pdfLine{t, "F1", bodySize, 0})
				}
			}
		case "table":
			for ri, row := range append([][]string{k.Head}, k.Rows...) {
				txt := strings.Join(row, "  |  ")
				for _, t := range wrap(txt, maxCols, "    ") {
					ls = append(ls, pdfLine{t, "F1", bodySize, 0})
				}
				if ri == 0 {
					ls = append(ls, pdfLine{strings.Repeat("-", maxCols), "F1", bodySize, 0})
				}
			}
		case "code":
			for _, t := range wrap(k.Text, maxCols, "") {
				ls = append(ls, pdfLine{t, "F1", bodySize, 0})
			}
		}
		ls = append(ls, pdfLine{"", "F1", bodySize, 0})
	}
	return ls
}

// WritePDF renders the report as a multi-page PDF 1.4 document.
func (r *Report) WritePDF(w io.Writer, l string) error {
	lines := r.pdfLines(l)
	var pages [][]pdfLine
	var cur []pdfLine
	used := 0.0
	room := pdfH - 2*pdfMargin
	for _, ln := range lines {
		h := bodyLead + ln.gap
		if ln.size > bodySize {
			h = ln.size*1.3 + ln.gap
		}
		if used+h > room && len(cur) > 0 {
			pages = append(pages, cur)
			cur, used = nil, 0
		}
		cur = append(cur, ln)
		used += h
	}
	if len(cur) > 0 || len(pages) == 0 {
		pages = append(pages, cur)
	}

	var buf bytes.Buffer
	var offs []int
	obj := func(body string) int {
		offs = append(offs, buf.Len())
		n := len(offs)
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", n, body)
		return n
	}
	buf.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	// Fixed object numbers: 1 catalog, 2 pages, 3 F1, 4 F2, 5 info; pages follow.
	np := len(pages)
	kids := make([]string, np)
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), np))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj("<< /Producer (REA Core) /Title (" + pdfEscape(latin1(r.File.Name)) + ") >>")
	for i, pg := range pages {
		var c strings.Builder
		y := pdfH - pdfMargin
		for _, ln := range pg {
			h := bodyLead + ln.gap
			if ln.size > bodySize {
				h = ln.size*1.3 + ln.gap
			}
			y -= h
			if ln.text != "" {
				fmt.Fprintf(&c, "BT /%s %.1f Tf %.1f %.1f Td (%s) Tj ET\n", ln.font, ln.size, pdfMargin, y+2, pdfEscape(latin1(ln.text)))
			}
		}
		fmt.Fprintf(&c, "BT /F1 8 Tf %.1f %.1f Td (%d/%d) Tj ET\n", pdfW-pdfMargin-20, 24.0, i+1, np)
		pageN := 6 + 2*i
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", pdfW, pdfH, pageN+1))
		obj(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", c.Len(), c.String()))
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&buf, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, xref)
	_, err := w.Write(buf.Bytes())
	return err
}
