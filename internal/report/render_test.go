package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func evilReport() *Report {
	return &Report{Tool: "rea", Version: "t", GeneratedAt: "now",
		File:     FileInfo{Name: `<script>alert(1)</script>.bin`, Path: "/x/a|b"},
		Findings: []Finding{{Severity: "high", Message: `<img src=x onerror=alert(1)>`}},
		Strings:  []string{"<svg onload=1>", "ação — ünï"}, StringsTotal: 2, ReadOnly: true, IntegrityVerified: true}
}

func TestHTMLEscapesAndHasNoScript(t *testing.T) {
	var b bytes.Buffer
	if err := evilReport().WriteHTML(&b, "pt"); err != nil {
		t.Fatal(err)
	}
	h := b.String()
	if strings.Contains(h, "<script") || strings.Contains(h, "<img") || strings.Contains(h, "<svg") {
		t.Fatal("raw tag leaked")
	}
	if !strings.Contains(h, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatal("finding text should be present but escaped")
	}
	if !strings.Contains(h, "Content-Security-Policy") || !strings.Contains(h, "default-src 'none'") {
		t.Fatal("CSP missing")
	}
}

func TestLanguages(t *testing.T) {
	var pt, en bytes.Buffer
	r := evilReport()
	r.WriteMarkdownLang(&pt, "pt")
	r.WriteMarkdownLang(&en, "en")
	if !strings.Contains(pt.String(), "Relatório REA") || !strings.Contains(en.String(), "REA Report") || strings.Contains(en.String(), "Achados") {
		t.Fatal("language switch failed")
	}
}

func TestPDFStructure(t *testing.T) {
	r := evilReport()
	for i := 0; i < 400; i++ {
		r.Strings = append(r.Strings, strings.Repeat("longstring", 20))
	}
	var b bytes.Buffer
	if err := r.WritePDF(&b, "pt"); err != nil {
		t.Fatal(err)
	}
	p := b.Bytes()
	if !bytes.HasPrefix(p, []byte("%PDF-1.4")) || !bytes.HasSuffix(p, []byte("%%EOF\n")) {
		t.Fatal("bad envelope")
	}
	if bytes.Contains(p, []byte("/JavaScript")) || bytes.Contains(p, []byte("/OpenAction")) || bytes.Contains(p, []byte("/Launch")) {
		t.Fatal("active content in PDF")
	}
	m := regexp.MustCompile(`/Count (\d+)`).FindSubmatch(p)
	if m == nil || string(m[1]) == "1" {
		t.Fatalf("expected multiple pages, got %v", m)
	}
	// xref offsets must point at "N 0 obj".
	sx := regexp.MustCompile(`startxref\n(\d+)`).FindSubmatch(p)
	var off int
	for _, c := range sx[1] {
		off = off*10 + int(c-'0')
	}
	if !bytes.HasPrefix(p[off:], []byte("xref")) {
		t.Fatal("startxref wrong")
	}
	for n, line := range regexp.MustCompile(`(\d{10}) 00000 n`).FindAllSubmatch(p, -1) {
		o := 0
		for _, c := range line[1] {
			o = o*10 + int(c-'0')
		}
		if !bytes.HasPrefix(p[o:], []byte(string(rune('0'+(n+1)%10)))) && !bytes.Contains(p[o:o+12], []byte(" 0 obj")) {
			t.Fatalf("obj %d offset wrong", n+1)
		}
	}
}
