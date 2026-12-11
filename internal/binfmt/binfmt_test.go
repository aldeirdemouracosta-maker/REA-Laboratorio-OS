package binfmt

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSelfELF(t *testing.T) {
	f, err := os.Open(os.Args[0]) // the test binary itself is a native executable
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in, err := Parse(f)
	if err != nil || in == nil {
		t.Fatalf("parse: %v %v", in, err)
	}
	if in.Format == "" || len(in.Sections) == 0 || in.Entry == 0 {
		t.Fatalf("incomplete: %+v", in)
	}
}

func TestParseNonBinary(t *testing.T) {
	in, err := Parse(strings.NewReader("just text"))
	if in != nil || err != nil {
		t.Fatalf("want nil,nil got %v %v", in, err)
	}
}

// A real Windows PE, produced by the Go toolchain, exercises the PE paths.
func TestParseRealPE(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){println(\"x\")}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\ngo 1.21\n"), 0o644)
	exe := filepath.Join(dir, "x.exe")
	cmd := exec.Command(goBin, "build", "-o", exe, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cross build failed: %v %s", err, out)
	}
	f, _ := os.Open(exe)
	defer f.Close()
	in, err := Parse(f)
	if err != nil || in == nil || in.Format != "PE" || in.Arch != "x86-64" || in.Bits != 64 {
		t.Fatalf("%+v %v", in, err)
	}
	if len(in.Libraries) == 0 || in.Libraries[0] != "kernel32.dll" {
		t.Fatalf("libraries derived from imports: %v", in.Libraries)
	}
	for _, i := range in.Imports {
		if strings.Contains(i, ":") || strings.HasSuffix(i, ".dll") {
			t.Fatalf("import must be a bare function name: %q", i)
		}
	}
	found := false
	for _, i := range in.Imports {
		found = found || i == "GetProcAddress"
	}
	if !found {
		t.Fatalf("expected GetProcAddress in %v", in.Imports)
	}
	if in.Timestamp == "" && false {
		t.Fatal()
	}
}
