// Package mcp implements a minimal Model Context Protocol server over
// stdio (newline-delimited JSON-RPC 2.0), using only the standard library.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

const ProtocolVersion = "2024-11-05"

// Tool is an MCP tool definition plus its handler.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any // JSON Schema for arguments
	Handler     func(args json.RawMessage) (string, error)
}

// Server dispatches JSON-RPC requests to tools.
type Server struct {
	Name, Version string
	tools         []Tool
	mu            sync.Mutex
}

func NewServer(name, version string) *Server { return &Server{Name: name, Version: version} }

func (s *Server) Register(t Tool) { s.tools = append(s.tools, t) }

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve reads requests from in and writes responses to out until EOF.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			s.write(enc, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if resp := s.handle(req); resp != nil {
			s.write(enc, *resp)
		}
	}
	return sc.Err()
}

func (s *Server) write(enc *json.Encoder, r response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = enc.Encode(r)
}

func (s *Server) handle(req request) *response {
	isNotification := len(req.ID) == 0
	ok := func(v any) *response {
		if isNotification {
			return nil
		}
		return &response{JSONRPC: "2.0", ID: req.ID, Result: v}
	}
	fail := func(code int, msg string) *response {
		if isNotification {
			return nil
		}
		return &response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{code, msg}}
	}
	switch req.Method {
	case "initialize":
		return ok(map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
		})
	case "ping":
		return ok(map[string]any{})
	case "tools/list":
		list := make([]map[string]any, 0, len(s.tools))
		for _, t := range s.tools {
			list = append(list, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.Schema})
		}
		return ok(map[string]any{"tools": list})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return fail(-32602, "invalid params")
		}
		for _, t := range s.tools {
			if t.Name != p.Name {
				continue
			}
			text, err := t.Handler(p.Arguments)
			if err != nil { // tool errors are reported in-band, per MCP spec
				return ok(map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": err.Error()}}})
			}
			return ok(map[string]any{"content": []map[string]any{{"type": "text", "text": text}}})
		}
		return fail(-32602, fmt.Sprintf("unknown tool %q", p.Name))
	}
	if isNotification { // e.g. notifications/initialized
		return nil
	}
	return fail(-32601, "method not found: "+req.Method)
}

// Tools returns the registered tools.
func (s *Server) Tools() []Tool { return s.tools }

// Call runs a tool by name, outside of any JSON-RPC session (used by REA Chat
// so the local LLM and MCP clients share the same guarded handlers).
func (s *Server) Call(name string, args json.RawMessage) (string, error) {
	for _, t := range s.tools {
		if t.Name == name {
			return t.Handler(args)
		}
	}
	return "", fmt.Errorf("unknown tool %q", name)
}
