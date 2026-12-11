package gui

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func setup(t *testing.T) (*Server, string, http.Handler) {
	root := t.TempDir()
	s, err := New([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	return s, root, s.Handler()
}

func do(h http.Handler, method, path, host string, s *Server, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, body)
	r.Host = host
	if s != nil {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: s.Token})
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAuthAndHost(t *testing.T) {
	s, _, h := setup(t)
	if w := do(h, "GET", "/", "127.0.0.1:1", nil, nil, nil); w.Code != 401 {
		t.Fatalf("no cookie: %d", w.Code)
	}
	if w := do(h, "GET", "/api/samples", "127.0.0.1:1", nil, nil, nil); w.Code != 401 {
		t.Fatalf("api without cookie: %d", w.Code)
	}
	if w := do(h, "GET", "/", "evil.example.com", s, nil, nil); w.Code != 403 {
		t.Fatalf("rebinding host: %d", w.Code)
	}
	if w := do(h, "GET", "/?t=wrong", "127.0.0.1:1", nil, nil, nil); w.Code != 403 {
		t.Fatalf("bad token: %d", w.Code)
	}
	w := do(h, "GET", "/?t="+s.Token, "127.0.0.1:1", nil, nil, nil)
	if w.Code != 303 || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly") {
		t.Fatalf("token login: %d %v", w.Code, w.Header())
	}
	w = do(h, "GET", "/", "localhost:1", s, nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Topeira") {
		t.Fatalf("index: %d", w.Code)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Fatalf("csp: %q", csp)
	}
}

func TestPostNeedsHeader(t *testing.T) {
	s, _, h := setup(t)
	w := do(h, "POST", "/api/analyze", "127.0.0.1:1", s, strings.NewReader(`{}`), nil)
	if w.Code != 403 {
		t.Fatalf("csrf header: %d", w.Code)
	}
}

func TestAnalyzeRootsAndUpload(t *testing.T) {
	s, root, h := setup(t)
	hdr := map[string]string{"X-REA": "1", "Content-Type": "application/json"}
	// outside root
	out := filepath.Join(t.TempDir(), "x")
	os.WriteFile(out, []byte("x"), 0o644)
	w := do(h, "POST", "/api/analyze", "127.0.0.1:1", s, strings.NewReader(`{"path":"`+out+`"}`), hdr)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "outside the allowed roots") {
		t.Fatalf("escape: %d %s", w.Code, w.Body.String())
	}
	// upload twice: no overwrite, hostile name sanitised
	up := func() map[string]string {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		fw, _ := mw.CreateFormFile("file", "../../etc/pa<s>swd.bin")
		fw.Write([]byte("\x7fELFdata"))
		mw.Close()
		w := do(h, "POST", "/api/upload", "127.0.0.1:1", s, &b, map[string]string{"X-REA": "1", "Content-Type": mw.FormDataContentType()})
		if w.Code != 200 {
			t.Fatalf("upload: %d %s", w.Code, w.Body.String())
		}
		return map[string]string{"body": w.Body.String()}
	}
	a, b := up(), up()
	if a["body"] == b["body"] {
		t.Fatal("second upload overwrote the first")
	}
	files, _ := os.ReadDir(root)
	if len(files) != 2 {
		t.Fatalf("files: %v", files)
	}
	for _, f := range files {
		if strings.ContainsAny(f.Name(), "<>/") {
			t.Fatalf("bad name %q", f.Name())
		}
		if info, _ := f.Info(); info.Mode().Perm() != 0o444 {
			t.Fatalf("mode %v", info.Mode())
		}
	}
	// analyze uploaded file
	p := filepath.Join(root, files[0].Name())
	w = do(h, "POST", "/api/analyze", "127.0.0.1:1", s, strings.NewReader(`{"path":"`+p+`"}`), hdr)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"integrity_verified": true`) {
		t.Fatalf("analyze: %d %s", w.Code, w.Body.String())
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	s, _, _ := setup(t)
	if _, _, err := s.Listen("0.0.0.0:0"); err == nil {
		t.Fatal("must refuse non-loopback")
	}
	ln, url, err := s.Listen("127.0.0.1:0")
	if err != nil || !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatal(err, url)
	}
	ln.Close()
}

func TestExportFormats(t *testing.T) {
	s, root, h := setup(t)
	f := filepath.Join(root, "<b>x.bin")
	os.WriteFile(f, []byte("hello <script>alert(1)</script> world strings here"), 0o644)
	hdr := map[string]string{"X-REA": "1", "Content-Type": "application/json"}
	for fmtName, want := range map[string]string{"pdf": "application/pdf", "html": "text/html", "md": "text/markdown"} {
		w := do(h, "POST", "/api/analyze", "127.0.0.1:1", s, strings.NewReader(`{"path":`+strconv.Quote(f)+`,"format":"`+fmtName+`","lang":"en"}`), hdr)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), want) {
			t.Fatalf("%s: %d %s %q", fmtName, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
		if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: download headers missing", fmtName)
		}
		body := w.Body.String()
		if fmtName == "html" && (strings.Contains(body, "<script") || !strings.Contains(body, "REA Report")) {
			t.Fatalf("html: %s", body)
		}
		if fmtName == "pdf" && !strings.HasPrefix(body, "%PDF-1.4") {
			t.Fatal("pdf header")
		}
	}
}

// The UI map must stay consistent with the markup and the actions, and the
// web assets must keep the CSP promise: no inline script/style, no external
// resources, no frameworks.
func TestUIMapAndAssets(t *testing.T) {
	read := func(p string) string {
		b, err := webFS.ReadFile("web/" + p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	htmlSrc, mapSrc, actSrc := read("index.html"), read("js/map.js"), read("js/actions.js")
	for _, m := range regexp.MustCompile(`el: '#([A-Za-z0-9_-]+)'`).FindAllStringSubmatch(mapSrc, -1) {
		if !strings.Contains(htmlSrc, `id="`+m[1]+`"`) {
			t.Errorf("map element #%s not in index.html", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`'(#[A-Za-z0-9_-]+)'`).FindAllStringSubmatch(mapSrc, -1) {
		if !strings.Contains(htmlSrc, `id="`+m[1][1:]+`"`) {
			t.Errorf("map output %s not in index.html", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`(?:click|change|submit|keydown|dragenter|dragover|dragleave|drop): '([A-Za-z]+)'`).FindAllStringSubmatch(mapSrc, -1) {
		if !strings.Contains(actSrc, "export function "+m[1]+"(") && !strings.Contains(actSrc, "export async function "+m[1]+"(") {
			t.Errorf("map action %s not exported by actions.js", m[1])
		}
	}
	if regexp.MustCompile(`(?i)<script(\s[^>]*)?>[^<]`).MatchString(htmlSrc) || regexp.MustCompile(`(?i)\s(style|on[a-z]+)=`).MatchString(htmlSrc) || strings.Contains(htmlSrc, "<style") {
		t.Error("index.html has inline script/style/event handler")
	}
	if regexp.MustCompile(`(?i)(href|src|action)="https?:`).MatchString(htmlSrc) {
		t.Error("index.html references an external URL")
	}
	entries, _ := webFS.ReadDir("web/js")
	for _, e := range entries {
		src := regexp.MustCompile(`(?m)^\s*//.*$|\s//\s.*$`).ReplaceAllString(read("js/"+e.Name()), "")
		if regexp.MustCompile(`(?:fetch|import|src\s*=|href\s*=)\s*\(?\s*['"]https?:`).MatchString(src) {
			t.Errorf("js/%s loads an external resource", e.Name())
		}
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'"} {
			if strings.Contains(src, bad) {
				t.Errorf("js/%s uses %q", e.Name(), bad)
			}
		}
	}
	css, _ := webFS.ReadDir("web/css")
	for _, e := range css {
		if regexp.MustCompile(`url\(\s*['"]?https?:|@import`).MatchString(read("css/" + e.Name())) {
			t.Errorf("css/%s loads an external resource", e.Name())
		}
	}
}
