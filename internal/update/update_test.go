package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/trust"
)

const goodRule = `rule T_Demo { strings: $a = "ZZTOPZZ" condition: $a }`

func mk(t *testing.T, ver int, rule string) []byte {
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "rules"), 0o755)
	os.WriteFile(filepath.Join(src, "rules", "x.yar"), []byte(rule), 0o644)
	pkg, err := Build(src, "rules", ver, "n")
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

func TestApplyFlow(t *testing.T) {
	pub, sec, _ := trust.GenerateKey()
	dest := t.TempDir()
	pkg := mk(t, 1, goodRule)
	sig, _ := trust.Sign(sec, pkg)
	if _, err := Apply(pkg, sig, pub, dest, true); err != nil {
		t.Fatal(err)
	}
	if Installed(dest) != 0 {
		t.Fatal("dry run must not install")
	}
	if _, err := Apply(pkg, sig, pub, dest, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "rules", "x.yar")); string(b) != goodRule || Installed(dest) != 1 {
		t.Fatal("not installed")
	}
	if _, err := Apply(pkg, sig, pub, dest, false); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("replay must be refused: %v", err)
	}
	// tampered package
	bad := append([]byte{}, mk(t, 2, goodRule)...)
	bad[len(bad)/2] ^= 0xff
	if _, err := Apply(bad, sig, pub, dest, false); err == nil {
		t.Fatal("signature must fail")
	}
	// wrong key
	pub2, _, _ := trust.GenerateKey()
	p2 := mk(t, 3, goodRule)
	s2, _ := trust.Sign(sec, p2)
	if _, err := Apply(p2, s2, pub2, dest, false); err == nil {
		t.Fatal("wrong key must fail")
	}
	// invalid rule, correctly signed → still refused, nothing installed
	p3 := mk(t, 4, "rule Broken { condition: ")
	s3, _ := trust.Sign(sec, p3)
	if _, err := Apply(p3, s3, pub, dest, false); err == nil || Installed(dest) != 1 {
		t.Fatalf("invalid rule must be refused: %v", err)
	}
}

func evil(entries map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, c := range entries {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestRejectsEscapesAndStrays(t *testing.T) {
	for name, entries := range map[string]map[string]string{
		"traversal": {"manifest.json": `{"name":"x","version":1,"files":[{"path":"rules/../../etc/x","sha256":"00","size":1}]}`, "files/rules/../../etc/x": "a"},
		"badtop":    {"manifest.json": `{"name":"x","version":1,"files":[{"path":"etc/passwd","sha256":"00","size":1}]}`, "files/etc/passwd": "a"},
		"stray":     {"manifest.json": `{"name":"x","version":1,"files":[]}`, "evil.sh": "x"},
	} {
		if _, _, err := Read(evil(entries)); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}
