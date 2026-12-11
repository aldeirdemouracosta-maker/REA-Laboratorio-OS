package ghidra

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeWithFakeRunner(t *testing.T) {
	sample := filepath.Join(t.TempDir(), "s.bin")
	os.WriteFile(sample, []byte("x"), 0o444)
	var got []string
	c := &Client{Home: "/fake", Run: func(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
		got = append([]string{name}, args...)
		// emulate the Ghidra script writing its export (last arg)
		out := args[len(args)-1]
		return nil, os.WriteFile(out, []byte(`{"program":"s.bin","function_count":1,"functions":[{"name":"main","entry":"00401000","size":42,"thunk":false}],"imports":["libc::puts"],"strings":[{"addr":"00402000","value":"hi"}]}`), 0o600)
	}}
	res, _, err := c.Analyze(context.Background(), sample)
	if err != nil {
		t.Fatal(err)
	}
	if res.Functions[0].Name != "main" || res.Imports[0] != "libc::puts" {
		t.Fatalf("%+v", res)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{"-readOnly", "-deleteProject", "-postScript ExportREA.java"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %s", want, joined)
		}
	}
	if b, _ := os.ReadFile(sample); string(b) != "x" {
		t.Fatal("sample modified")
	}
}

func TestNotInstalled(t *testing.T) {
	t.Setenv("GHIDRA_HOME", "/nonexistent")
	if _, err := New(); err == nil {
		t.Skip("a real Ghidra is installed")
	}
}
