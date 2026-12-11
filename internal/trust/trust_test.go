package trust

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	pub, sec, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("pacote")
	sig, err := Sign(sec, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, sig, data); err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, sig, []byte("pacotf")); err == nil {
		t.Fatal("tampered data must fail")
	}
	pub2, _, _ := GenerateKey()
	if err := Verify(pub2, sig, data); err == nil {
		t.Fatal("wrong key must fail")
	}
	if err := Verify(pub, "lixo", data); err == nil {
		t.Fatal("garbage sig must fail")
	}
	if fp, err := Fingerprint(pub); err != nil || len(fp) != 32 {
		t.Fatal(fp, err)
	}
}

func TestSBOM(t *testing.T) {
	b, err := SBOM("rea", "v1", &debug.BuildInfo{GoVersion: "go1.24.1"})
	if err != nil || !strings.Contains(string(b), "CycloneDX") || !strings.Contains(string(b), "pkg:golang/stdlib@1.24.1") {
		t.Fatal(string(b), err)
	}
}
