package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/llm"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

func TestChatToolLoop(t *testing.T) {
	var reqs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			fmt.Fprint(w, `{"models":[{"name":"m"}]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		reqs = append(reqs, string(body))
		if !strings.Contains(string(body), "resultado_ferramenta nome=") {
			// first turn: ask for the hash tool on the sample, then try to escape the root
			fmt.Fprintln(w, `{"message":{"content":"<tool>{\"name\":\"rea_hash\",\"args\":{\"path\":\"`+strings.ReplaceAll(sample, `\`, `\\`)+`\"}}</tool>"},"done":true}`)
			return
		}
		fmt.Fprintln(w, `{"message":{"content":"concluído"},"done":true}`)
	}))
	defer srv.Close()
	dir := t.TempDir()
	sample = filepath.Join(dir, "s.bin")
	os.WriteFile(sample, []byte("abc"), 0o644)
	var out, errb bytes.Buffer
	code := chatCmd([]string{"-backend", "ollama", "-url", srv.URL, sample}, strings.NewReader("/sair\n"), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "concluído") {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
	if len(reqs) != 2 || !strings.Contains(reqs[1], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
		t.Fatalf("tool result not fed back: %v", reqs)
	}
}

var sample string

func TestParseToolCall(t *testing.T) {
	if c := llm.ParseToolCall("x <tool>{\"name\":\"rea_hash\",\"args\":{\"path\":\"/a\"}}</tool>"); c == nil || c.Name != "rea_hash" {
		t.Fatal(c)
	}
	if llm.ParseToolCall("sem ferramenta") != nil || llm.ParseToolCall("<tool>{lixo}</tool>") != nil {
		t.Fatal("false positive")
	}
}

func TestChatToolOutsideRootDenied(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(other, "x"), []byte("y"), 0o644)
	var second string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			fmt.Fprint(w, `{"models":[{"name":"m"}]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "resultado_ferramenta nome=") {
			second = string(body)
			fmt.Fprintln(w, `{"message":{"content":"ok"},"done":true}`)
			return
		}
		fmt.Fprintln(w, `{"message":{"content":"<tool>{\"name\":\"rea_hash\",\"args\":{\"path\":\"`+filepath.Join(other, "x")+`\"}}</tool>"},"done":true}`)
	}))
	defer srv.Close()
	var out, errb bytes.Buffer
	chatCmd([]string{"-backend", "ollama", "-url", srv.URL, "-root", root}, strings.NewReader("faça\n/sair\n"), &out, &errb)
	if !strings.Contains(second, "outside the allowed roots") {
		t.Fatalf("escape not blocked: %q", second)
	}
}

func TestSuspiciousImportsOnPE(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){println(1)}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\ngo 1.21\n"), 0o644)
	cmd := exec.Command(goBin, "build", "-o", "x.exe", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("%v %s", err, out)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"analyze", "-format", "json", filepath.Join(dir, "x.exe")}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	s := out.String()
	if !strings.Contains(s, "sensitive API: GetProcAddress") {
		t.Fatalf("PE import indicator missing")
	}
	if strings.Contains(s, "no symbol table") {
		t.Fatal("stripped finding must not apply to PE")
	}
}

func TestSignVerifyCLI(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "pkg.bin")
	os.WriteFile(f, []byte("conteudo"), 0o644)
	k := filepath.Join(d, "k")
	var o, e bytes.Buffer
	if rc := run([]string{"keygen", k}, &o, &e); rc != 0 {
		t.Fatal(rc, e.String())
	}
	if rc := run([]string{"keygen", k}, &o, &e); rc == 0 {
		t.Fatal("must not overwrite keys")
	}
	if rc := run([]string{"sign", k + ".sec", f}, &o, &e); rc != 0 {
		t.Fatal(rc, e.String())
	}
	if rc := run([]string{"verify", k + ".pub", f}, &o, &e); rc != 0 {
		t.Fatal(rc, e.String())
	}
	os.WriteFile(f, []byte("alterado"), 0o644)
	if rc := run([]string{"verify", k + ".pub", f}, &o, &e); rc == 0 {
		t.Fatal("tampered file must fail")
	}
	o.Reset()
	if rc := run([]string{"sbom"}, &o, &e); rc != 0 || !strings.Contains(o.String(), "CycloneDX") {
		t.Fatal(rc, o.String())
	}
}

func TestUpdateCLI(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "src", "rules")
	os.MkdirAll(src, 0o755)
	os.WriteFile(filepath.Join(src, "n.yar"), []byte(`rule Novo { strings: $a = "QQQ" condition: $a }`), 0o644)
	k := filepath.Join(d, "k")
	var o, e bytes.Buffer
	pkg := filepath.Join(d, "u.reapkg")
	dest := filepath.Join(d, "dest")
	steps := [][]string{
		{"keygen", k},
		{"update", "make", "-version", "5", "-o", pkg, filepath.Join(d, "src")},
		{"sign", k + ".sec", pkg},
		{"update", "apply", "-pubkey", k + ".pub", "-dest", dest, "-dry-run", pkg},
		{"update", "apply", "-pubkey", k + ".pub", "-dest", dest, pkg},
	}
	for _, s := range steps {
		if rc := run(s, &o, &e); rc != 0 {
			t.Fatalf("%v: rc=%d %s", s, rc, e.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dest, "rules", "n.yar")); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"update", "apply", "-pubkey", k + ".pub", "-dest", dest, pkg}, &o, &e); rc == 0 {
		t.Fatal("replay must fail")
	}
	o.Reset()
	run([]string{"update", "status", "-dest", dest}, &o, &e)
	if !strings.Contains(o.String(), ": 5") {
		t.Fatal(o.String())
	}
}
