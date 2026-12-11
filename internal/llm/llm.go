// Package llm talks to local LLM servers: Ollama (native API) and
// llama.cpp / LM Studio (OpenAI-compatible API). Stdlib only, streaming.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Backend kinds.
const (
	Ollama   = "ollama"
	LlamaCpp = "llamacpp"
	LMStudio = "lmstudio"
)

// Kinds lists all supported backends in detection order.
var Kinds = []string{Ollama, LlamaCpp, LMStudio}

// DefaultURL returns the stock local address of a backend.
func DefaultURL(kind string) string {
	switch kind {
	case Ollama:
		return "http://127.0.0.1:11434"
	case LlamaCpp:
		return "http://127.0.0.1:8080"
	case LMStudio:
		return "http://127.0.0.1:1234"
	}
	return ""
}

// Message is one chat turn.
type Message struct {
	Role    string `json:"role"` // system, user, assistant
	Content string `json:"content"`
}

// Client is a chat client for one backend.
type Client struct {
	Kind    string
	BaseURL string
	Model   string
	HTTP    *http.Client
}

// New validates the configuration. Samples under analysis are sensitive, so
// non-loopback servers are refused unless allowRemote is set.
func New(kind, baseURL, model string, allowRemote bool) (*Client, error) {
	if DefaultURL(kind) == "" {
		return nil, fmt.Errorf("unknown backend %q (use ollama, llamacpp or lmstudio)", kind)
	}
	if baseURL == "" {
		baseURL = DefaultURL(kind)
	}
	baseURL = strings.TrimRight(baseURL, "/")
	if !allowRemote && !IsLoopback(baseURL) {
		return nil, fmt.Errorf("refusing non-local LLM server %s: analysis data would leave this machine (use -allow-remote to override)", baseURL)
	}
	return &Client{Kind: kind, BaseURL: baseURL, Model: model, HTTP: &http.Client{}}, nil
}

// IsLoopback reports whether the URL's host is localhost or a loopback IP.
func IsLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// Models lists the models the server offers.
func (c *Client) Models(ctx context.Context) ([]string, error) {
	path := "/v1/models"
	if c.Kind == Ollama {
		path = "/api/tags"
	}
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []string
	if c.Kind == Ollama {
		var v struct {
			Models []struct{ Name string } `json:"models"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
			return nil, err
		}
		for _, m := range v.Models {
			out = append(out, m.Name)
		}
		return out, nil
	}
	var v struct {
		Data []struct{ ID string } `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, err
	}
	for _, m := range v.Data {
		out = append(out, m.ID)
	}
	return out, nil
}

// Chat sends msgs and streams the answer; onDelta (optional) receives each
// fragment. The full answer is returned.
func (c *Client) Chat(ctx context.Context, msgs []Message, onDelta func(string)) (string, error) {
	model := c.Model
	if model == "" {
		ms, err := c.Models(ctx)
		if err != nil {
			return "", err
		}
		if len(ms) == 0 && c.Kind != LlamaCpp { // llama.cpp serves one model, name optional
			return "", errors.New("server reports no models; load one first")
		}
		if len(ms) > 0 {
			model = ms[0]
		}
	}
	path := "/v1/chat/completions"
	if c.Kind == Ollama {
		path = "/api/chat"
	}
	resp, err := c.do(ctx, http.MethodPost, path, map[string]any{"model": model, "messages": msgs, "stream": true})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var full strings.Builder
	emit := func(s string) {
		if s == "" {
			return
		}
		full.WriteString(s)
		if onDelta != nil {
			onDelta(s)
		}
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if c.Kind == Ollama {
			var v struct {
				Message struct{ Content string } `json:"message"`
				Done    bool                     `json:"done"`
				Error   string                   `json:"error"`
			}
			if err := json.Unmarshal([]byte(line), &v); err != nil {
				return full.String(), fmt.Errorf("bad stream line: %w", err)
			}
			if v.Error != "" {
				return full.String(), errors.New(v.Error)
			}
			emit(v.Message.Content)
			if v.Done {
				break
			}
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var v struct {
			Choices []struct {
				Delta struct{ Content string } `json:"delta"`
			} `json:"choices"`
			Error *struct{ Message string } `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &v); err != nil {
			return full.String(), fmt.Errorf("bad stream chunk: %w", err)
		}
		if v.Error != nil {
			return full.String(), errors.New(v.Error.Message)
		}
		if len(v.Choices) > 0 {
			emit(v.Choices[0].Delta.Content)
		}
	}
	if err := sc.Err(); err != nil {
		return full.String(), err
	}
	return full.String(), nil
}

// Detect probes the default local address of every backend and returns
// the ones that answer.
func Detect(ctx context.Context) []*Client {
	var found []*Client
	for _, k := range Kinds {
		c, _ := New(k, "", "", false)
		c.HTTP = &http.Client{Timeout: 1500 * time.Millisecond}
		if _, err := c.Models(ctx); err == nil {
			c.HTTP = &http.Client{}
			found = append(found, c)
		}
	}
	return found
}
