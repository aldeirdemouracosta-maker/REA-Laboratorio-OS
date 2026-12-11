package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rpc(t *testing.T, s *Server, lines ...string) []map[string]any {
	var out bytes.Buffer
	if err := s.Serve(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	dec := json.NewDecoder(&out)
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		res = append(res, m)
	}
	return res
}

func TestHandshakeListCall(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "abc")
	os.WriteFile(f, []byte("abc"), 0o644)
	s := NewREAServer([]string{root})
	r := rpc(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rea_hash","arguments":{"path":"`+f+`"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rea_hash","arguments":{"path":"/etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"nope"}`,
	)
	if len(r) != 5 { // notification gets no reply
		t.Fatalf("got %d responses", len(r))
	}
	tools := r[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 6 {
		t.Fatalf("tools: %v", tools)
	}
	txt := r[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(txt, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
		t.Fatal(txt)
	}
	if r[3]["result"].(map[string]any)["isError"] != true {
		t.Fatal("outside root must be an in-band error")
	}
	if r[4]["error"] == nil {
		t.Fatal("unknown method must error")
	}
}

func TestSymlinkEscapeBlocked(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	secret := filepath.Join(other, "s")
	os.WriteFile(secret, []byte("x"), 0o644)
	link := filepath.Join(root, "l")
	os.Symlink(secret, link)
	if _, err := pathGuard([]string{root})(link); err == nil {
		t.Fatal("symlink escape allowed")
	}
}
