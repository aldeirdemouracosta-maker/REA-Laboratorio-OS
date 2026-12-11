package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/extract"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/ghidra"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/hashing"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/netinvest"
)

// NewREAServer builds the REA MCP server. If roots is non-empty, tools only
// accept files located inside one of those directories.
func NewREAServer(roots []string) *Server {
	s := NewServer("rea-core", analyzer.Version)
	guard := pathGuard(roots)
	fileSchema := func(extra map[string]any) map[string]any {
		props := map[string]any{"path": map[string]any{"type": "string", "description": "Path of the sample file (read-only)"}}
		for k, v := range extra {
			props[k] = v
		}
		return map[string]any{"type": "object", "properties": props, "required": []string{"path"}}
	}
	s.Register(Tool{
		Name:        "rea_analyze",
		Description: "Read-only static triage of a file: hashes, type, entropy, strings, ELF/PE structure, ZIP/APK contents, firmware/ISO signatures. Original is never modified.",
		Schema:      fileSchema(map[string]any{"format": map[string]any{"type": "string", "enum": []string{"md", "json"}, "default": "md"}}),
		Handler: func(raw json.RawMessage) (string, error) {
			var a struct{ Path, Format string }
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			p, err := guard(a.Path)
			if err != nil {
				return "", err
			}
			rep, err := analyzer.Analyze(p, analyzer.DefaultOptions())
			if err != nil {
				return "", err
			}
			var b bytes.Buffer
			if a.Format == "json" {
				err = rep.WriteJSON(&b)
			} else {
				err = rep.WriteMarkdown(&b)
			}
			return b.String(), err
		},
	})
	s.Register(Tool{
		Name:        "rea_hash",
		Description: "MD5, SHA-1 and SHA-256 of a file.",
		Schema:      fileSchema(nil),
		Handler: func(raw json.RawMessage) (string, error) {
			var a struct{ Path string }
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			p, err := guard(a.Path)
			if err != nil {
				return "", err
			}
			f, err := os.Open(p)
			if err != nil {
				return "", err
			}
			defer f.Close()
			d, _, err := hashing.Compute(f)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("md5 %s\nsha1 %s\nsha256 %s", d.MD5, d.SHA1, d.SHA256), nil
		},
	})
	s.Register(Tool{
		Name:        "rea_ghidra",
		Description: "Import a sample into headless Ghidra (read-only, throw-away project) and return functions, imports and strings as JSON. Requires GHIDRA_HOME. Can take minutes.",
		Schema:      fileSchema(nil),
		Handler: func(raw json.RawMessage) (string, error) {
			var a struct{ Path string }
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			p, err := guard(a.Path)
			if err != nil {
				return "", err
			}
			c, err := ghidra.New()
			if err != nil {
				return "", err
			}
			res, log, err := c.Analyze(context.Background(), p)
			if err != nil {
				return "", fmt.Errorf("%w\n%s", err, tail(log, 2000))
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return string(b), nil
		},
	})
	s.Register(Tool{
		Name:        "rea_url_check",
		Description: "Offline lexical analysis of a URL (userinfo trick, IP/IDN lookalikes, shorteners, executable extensions). No network access; also returns a defanged version.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string", "description": "URL, defanged forms like hxxp://a[.]b are accepted"}}, "required": []string{"url"}},
		Handler: func(raw json.RawMessage) (string, error) {
			var a struct{ URL string }
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			info, err := netinvest.CheckURL(a.URL)
			if err != nil {
				return "", err
			}
			b, _ := json.MarshalIndent(info, "", "  ")
			return string(b), nil
		},
	})
	s.Register(Tool{
		Name:        "rea_extract",
		Description: "Safely unpack a ZIP/tar[.gz]/SquashFS (optionally at a byte offset inside a firmware image) into <root>/extracted/<hash>. Never creates symlinks/devices/setuid, files are read-only and hashed, size limits apply. Returns the manifest. Requires user approval.",
		Schema:      fileSchema(map[string]any{"offset": map[string]any{"type": "integer", "description": "byte offset of the filesystem inside the file (default 0)"}}),
		Handler: func(raw json.RawMessage) (string, error) {
			var a struct {
				Path   string
				Offset int64
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			p, err := guard(a.Path)
			if err != nil {
				return "", err
			}
			base := os.TempDir()
			if len(roots) > 0 {
				base = roots[0]
			}
			f, err := os.Open(p)
			if err != nil {
				return "", err
			}
			d, _, err := hashing.Compute(f)
			f.Close()
			if err != nil {
				return "", err
			}
			dest := filepath.Join(base, "extracted", fmt.Sprintf("%s-%x", d.SHA256[:16], a.Offset))
			res, err := extract.Extract(context.Background(), p, extract.Options{Dest: dest, Offset: a.Offset})
			if res == nil {
				return "", err
			}
			if len(res.Entries) > 200 {
				res.Entries = res.Entries[:200]
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			if err != nil {
				return string(b), fmt.Errorf("%w\n%s", err, b)
			}
			return string(b), nil
		},
	})
	quarantine := filepath.Join(os.TempDir(), "rea-quarantine")
	if len(roots) > 0 {
		quarantine = filepath.Join(roots[0], "quarantine")
	}
	s.Register(Tool{
		Name:        "rea_url_fetch",
		Description: "Download a URL into a read-only quarantine (SSRF-guarded, never executed) and analyse redirects, TLS, headers, HTML and the file itself. Needs network access (on the live ISO: rea-net on). Requires user approval.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}, "required": []string{"url"}},
		Handler: func(raw json.RawMessage) (string, error) {
			var a struct{ URL string }
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			res, err := netinvest.Fetch(context.Background(), a.URL, netinvest.Options{QuarantineDir: quarantine})
			if err != nil {
				return "", err
			}
			if res.Report != nil && len(res.Report.Strings) > 40 {
				res.Report.Strings = res.Report.Strings[:40]
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return string(b), nil
		},
	})
	return s
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// pathGuard returns a function that resolves symlinks and enforces roots.
func pathGuard(roots []string) func(string) (string, error) {
	var abs []string
	for _, r := range roots {
		if a, err := filepath.EvalSymlinks(r); err == nil {
			if a, err = filepath.Abs(a); err == nil {
				abs = append(abs, a)
			}
		}
	}
	return func(p string) (string, error) {
		if p == "" {
			return "", errors.New("path is required")
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", err
		}
		real, _ = filepath.Abs(real)
		if len(roots) == 0 {
			return real, nil
		}
		for _, r := range abs {
			if real == r || strings.HasPrefix(real, r+string(filepath.Separator)) {
				return real, nil
			}
		}
		return "", fmt.Errorf("path %q is outside the allowed roots", p)
	}
}
