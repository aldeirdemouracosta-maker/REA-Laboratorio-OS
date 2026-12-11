package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeELFAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.bin")
	data := append([]byte("\x7fELF"), []byte("hello_reverse_engineering\x00\x01\x02")...)
	if err := os.WriteFile(p, data, 0o444); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"analyze", "-format", "json", p}, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["integrity_verified"] != true || m["read_only"] != true {
		t.Fatalf("integrity flags: %v", m)
	}
	if !strings.Contains(out.String(), "ELF") || !strings.Contains(out.String(), "hello_reverse_engineering") {
		t.Fatalf("missing type/strings: %s", out.String())
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(after, data) {
		t.Fatal("original modified")
	}
}

func TestHashKnownVector(t *testing.T) {
	p := filepath.Join(t.TempDir(), "abc")
	os.WriteFile(p, []byte("abc"), 0o644)
	var out bytes.Buffer
	run([]string{"hash", p}, &out, &out)
	if !strings.Contains(out.String(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
		t.Fatal(out.String())
	}
}

func TestRefuseOverwriteOriginal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte("data"), 0o644)
	var o, e bytes.Buffer
	if code := run([]string{"analyze", "-o", p, p}, &o, &e); code == 0 {
		t.Fatal("should refuse")
	}
	if b, _ := os.ReadFile(p); string(b) != "data" {
		t.Fatal("original clobbered")
	}
}

func TestChatWithFakeOllama(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			fmt.Fprint(w, `{"models":[{"name":"m"}]}`)
		case "/api/chat":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "dados_nao_confiaveis") {
				http.Error(w, "report missing", 400)
				return
			}
			fmt.Fprintln(w, `{"message":{"content":"triagem ok"},"done":true}`)
		}
	}))
	defer srv.Close()
	p := filepath.Join(t.TempDir(), "s.bin")
	os.WriteFile(p, []byte("\x7fELFxx"), 0o644)
	var out, errb bytes.Buffer
	code := chatCmd([]string{"-backend", "ollama", "-url", srv.URL, p}, strings.NewReader("/sair\n"), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "triagem ok") {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
}
