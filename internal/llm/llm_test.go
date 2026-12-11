package llm

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func ollamaServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"models":[{"name":"llama3:8b"}]}`)
	})
	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `{"message":{"content":"Olá"},"done":false}`)
		fmt.Fprintln(w, `{"message":{"content":", mundo"},"done":false}`)
		fmt.Fprintln(w, `{"message":{"content":""},"done":true}`)
	})
	return httptest.NewServer(mux)
}

func openaiServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[{"id":"qwen2.5"}]}`)
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ELF\"}}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\" ok\"}}]}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	})
	return httptest.NewServer(mux)
}

func TestOllamaChatStream(t *testing.T) {
	s := ollamaServer()
	defer s.Close()
	c, err := New(Ollama, s.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	got, err := c.Chat(context.Background(), []Message{{"user", "oi"}}, func(d string) { parts = append(parts, d) })
	if err != nil || got != "Olá, mundo" || len(parts) != 2 {
		t.Fatalf("%q %v %v", got, parts, err)
	}
}

func TestOpenAICompatBackends(t *testing.T) {
	s := openaiServer()
	defer s.Close()
	for _, k := range []string{LlamaCpp, LMStudio} {
		c, _ := New(k, s.URL, "", false)
		got, err := c.Chat(context.Background(), []Message{{"user", "x"}}, nil)
		if err != nil || got != "ELF ok" {
			t.Fatalf("%s: %q %v", k, got, err)
		}
		ms, _ := c.Models(context.Background())
		if len(ms) != 1 || ms[0] != "qwen2.5" {
			t.Fatal(ms)
		}
	}
}

func TestRemoteRefusedByDefault(t *testing.T) {
	if _, err := New(Ollama, "http://192.168.1.50:11434", "", false); err == nil {
		t.Fatal("remote server must be refused")
	}
	if _, err := New(Ollama, "http://192.168.1.50:11434", "", true); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://localhost:1", "http://127.0.0.1:1", "http://[::1]:1"} {
		if !IsLoopback(u) {
			t.Fatal(u)
		}
	}
	if IsLoopback("http://localhost.evil.com") {
		t.Fatal("lookalike host accepted")
	}
}

func TestServerErrorSurfaced(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "model not found", 404)
	}))
	defer s.Close()
	c, _ := New(Ollama, s.URL, "m", false)
	if _, err := c.Chat(context.Background(), nil, nil); err == nil || !strings.Contains(err.Error(), "model not found") {
		t.Fatal(err)
	}
}
