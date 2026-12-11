// Package gui serves the REA-Laboratório graphical interface (the engineer
// mole) as a local web app. It only listens on loopback, requires a random
// per-run token, checks the Host header (DNS-rebinding), sends a strict CSP
// and the front end renders every sample-derived string with textContent.
package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/agent"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/llm"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/mcp"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/netinvest"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/notices"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
)

//go:embed web
var webFS embed.FS

const (
	cookieName = "rea_session"
	maxUpload  = 1 << 30
)

// Server is the GUI backend.
type Server struct {
	Roots []string
	Token string
	tools *mcp.Server

	mu       sync.Mutex
	sessions map[string]*agent.Session
}

// New creates a server confined to roots (the first is the upload target).
func New(roots []string) (*Server, error) {
	if len(roots) == 0 {
		return nil, errors.New("at least one root directory is required")
	}
	for _, r := range roots {
		if st, err := os.Stat(r); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("root %q is not a directory", r)
		}
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Server{Roots: roots, Token: hex.EncodeToString(b), tools: mcp.NewREAServer(roots),
		sessions: map[string]*agent.Session{}}, nil
}

// ListenAndServe binds addr (must be loopback) and returns the URL to open.
func (s *Server) Listen(addr string) (net.Listener, string, error) {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", err
	}
	if ip := net.ParseIP(h); h != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, "", fmt.Errorf("GUI only listens on loopback, got %q", h)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	return ln, fmt.Sprintf("http://%s/?t=%s", ln.Addr().String(), s.Token), nil
}

// Handler returns the full HTTP handler (exported for tests).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	static := http.FileServer(http.FS(sub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if t := r.URL.Query().Get("t"); t != "" {
			if !s.tokenOK(t) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.Token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !s.authed(r) {
			http.Error(w, "abra o endereço completo impresso pelo `rea gui` (com ?t=...)", http.StatusUnauthorized)
			return
		}
		static.ServeHTTP(w, r)
	})
	api := func(path string, h http.HandlerFunc) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if !s.authed(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodPost && r.Header.Get("X-REA") != "1" {
				http.Error(w, "missing X-REA header", http.StatusForbidden)
				return
			}
			h(w, r)
		})
	}
	api("/api/samples", s.samples)
	api("/api/analyze", s.analyze)
	api("/api/ghidra", s.ghidra)
	api("/api/upload", s.upload)
	api("/api/llm", s.llmInfo)
	api("/api/chat", s.chat)
	api("/api/notices", s.notices)
	api("/api/url", s.urlCheck)
	return s.secure(mux)
}

func (s *Server) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.Token)) == 1
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && s.tokenOK(c.Value)
}

func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "bad host", http.StatusForbidden) // DNS rebinding
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

type fileEntry struct {
	Path string `json:"path"`
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func (s *Server) samples(w http.ResponseWriter, r *http.Request) {
	out := []fileEntry{}
	for _, root := range s.Roots {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || len(out) >= 500 {
				return nil
			}
			if d.IsDir() {
				if rel, _ := filepath.Rel(root, p); strings.Count(rel, string(filepath.Separator)) >= 3 {
					return filepath.SkipDir
				}
				return nil
			}
			if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
				out = append(out, fileEntry{Path: p, Name: d.Name(), Size: info.Size()})
			}
			return nil
		})
	}
	writeJSON(w, 200, out)
}

type pathReq struct {
	Path   string `json:"path"`
	Format string `json:"format"`
	Lang   string `json:"lang"`
}

func readReq(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func (s *Server) analyze(w http.ResponseWriter, r *http.Request) {
	var req pathReq
	if err := readReq(r, &req); err != nil {
		httpErr(w, 400, err)
		return
	}
	switch req.Format {
	case "md", "html", "pdf":
		args, _ := json.Marshal(map[string]string{"path": req.Path, "format": "json"})
		out, err := s.tools.Call("rea_analyze", args)
		if err != nil {
			httpErr(w, 400, err)
			return
		}
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			httpErr(w, 500, err)
			return
		}
		lang := "pt"
		if req.Lang == "en" {
			lang = "en"
		}
		var buf bytes.Buffer
		var ctype, ext string
		switch req.Format {
		case "html":
			err, ctype, ext = rep.WriteHTML(&buf, lang), "text/html; charset=utf-8", "html"
		case "pdf":
			err, ctype, ext = rep.WritePDF(&buf, lang), "application/pdf", "pdf"
		default:
			err, ctype, ext = rep.WriteMarkdownLang(&buf, lang), "text/markdown; charset=utf-8", "md"
		}
		if err != nil {
			httpErr(w, 500, err)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="relatorio-rea.`+ext+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
		w.Write(buf.Bytes())
		return
	}
	args, _ := json.Marshal(map[string]string{"path": req.Path, "format": "json"})
	out, err := s.tools.Call("rea_analyze", args)
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, out)
}

func (s *Server) ghidra(w http.ResponseWriter, r *http.Request) {
	var req pathReq
	if err := readReq(r, &req); err != nil {
		httpErr(w, 400, err)
		return
	}
	args, _ := json.Marshal(map[string]string{"path": req.Path})
	out, err := s.tools.Call("rea_ghidra", args)
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, out)
}

var badName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// upload stores a COPY of the dropped file under the first root. It never
// overwrites an existing file and the copy is made read-only.
func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	mr, err := r.MultipartReader()
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			httpErr(w, 400, err)
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			continue
		}
		name := badName.ReplaceAllString(filepath.Base(part.FileName()), "_")
		if name == "" || name == "." || name == ".." {
			name = "amostra"
		}
		f, final, err := createUnique(s.Roots[0], name)
		if err != nil {
			httpErr(w, 500, err)
			return
		}
		_, cerr := io.Copy(f, part)
		f.Close()
		if cerr != nil {
			os.Remove(final)
			httpErr(w, 400, cerr)
			return
		}
		os.Chmod(final, 0o444)
		writeJSON(w, 200, map[string]string{"path": final, "name": filepath.Base(final)})
		return
	}
	httpErr(w, 400, errors.New("no file part"))
}

func createUnique(dir, name string) (*os.File, string, error) {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 0; i < 1000; i++ {
		n := name
		if i > 0 {
			n = fmt.Sprintf("%s-%d%s", base, i, ext)
		}
		p := filepath.Join(dir, n)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, p, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("too many files with that name")
}

func (s *Server) llmInfo(w http.ResponseWriter, r *http.Request) {
	type b struct {
		Kind   string   `json:"kind"`
		URL    string   `json:"url"`
		Models []string `json:"models"`
	}
	out := []b{}
	for _, c := range llm.Detect(r.Context()) {
		ms, _ := c.Models(r.Context())
		out = append(out, b{c.Kind, c.BaseURL, ms})
	}
	writeJSON(w, 200, out)
}

type chatReq struct {
	Session     string `json:"session"`
	Path        string `json:"path"`
	Text        string `json:"text"`
	Backend     string `json:"backend"`
	Model       string `json:"model"`
	AllowGhidra bool   `json:"allow_ghidra"`
	Lang        string `json:"lang"`
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	var req chatReq
	if err := readReq(r, &req); err != nil {
		httpErr(w, 400, err)
		return
	}
	if len(req.Session) < 8 || len(req.Session) > 64 {
		httpErr(w, 400, errors.New("invalid session id"))
		return
	}
	s.mu.Lock()
	sess := s.sessions[req.Session]
	s.mu.Unlock()
	if sess == nil {
		var c *llm.Client
		var err error
		if req.Backend == "" || req.Backend == "auto" {
			found := llm.Detect(r.Context())
			if len(found) == 0 {
				httpErr(w, 503, errors.New("nenhum servidor LLM local encontrado (Ollama, llama.cpp ou LM Studio)"))
				return
			}
			c = found[0]
			c.Model = req.Model
		} else if c, err = llm.New(req.Backend, "", req.Model, false); err != nil {
			httpErr(w, 400, err)
			return
		}
		sess = agent.New(c, s.tools)
		sess.SetLanguage(req.Lang)
		if req.Path != "" {
			a, _ := json.Marshal(map[string]string{"path": req.Path})
			if _, err := s.tools.Call("rea_hash", a); err != nil { // enforces roots
				httpErr(w, 400, err)
				return
			}
			rep, err := analyzer.Analyze(req.Path, analyzer.DefaultOptions())
			if err != nil {
				httpErr(w, 400, err)
				return
			}
			if err := sess.AddReport(rep); err != nil {
				httpErr(w, 500, err)
				return
			}
		}
		s.mu.Lock()
		s.sessions[req.Session] = sess
		s.mu.Unlock()
	}
	sess.Confirm = func(string) bool { return req.AllowGhidra }
	text := req.Text
	if text == "" {
		text = "Faça a triagem desta amostra: o que é, riscos e próximos passos de análise."
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	fl, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	send := func(v map[string]string) {
		enc.Encode(v)
		if fl != nil {
			fl.Flush()
		}
	}
	err := sess.Ask(r.Context(), text, func(e agent.Event) {
		send(map[string]string{"type": e.Type, "text": e.Text, "name": e.Name, "args": e.Args})
	})
	if err != nil {
		send(map[string]string{"type": "error", "text": err.Error()})
	}
	send(map[string]string{"type": "done"})
}

// Serve runs the server until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler()}
	go func() { <-ctx.Done(); srv.Shutdown(context.Background()) }()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) notices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, notices.BuildLang(notices.Gather(r.Context(), s.Roots), r.URL.Query().Get("lang")))
}

func (s *Server) urlCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL   string `json:"url"`
		Fetch bool   `json:"fetch"`
	}
	if err := readReq(r, &req); err != nil {
		httpErr(w, 400, err)
		return
	}
	if !req.Fetch {
		info, err := netinvest.CheckURL(req.URL)
		if err != nil {
			httpErr(w, 400, err)
			return
		}
		writeJSON(w, 200, map[string]any{"url": info, "findings": info.Findings})
		return
	}
	// The quarantine sits inside the first root so the download shows up in
	// the samples list. The GUI never allows private addresses or bad TLS.
	res, err := netinvest.Fetch(r.Context(), req.URL, netinvest.Options{QuarantineDir: filepath.Join(s.Roots[0], "quarantine")})
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	if res.Report != nil {
		res.Report.Strings = nil // keep the response small; open the file for the full report
	}
	writeJSON(w, 200, res)
}
