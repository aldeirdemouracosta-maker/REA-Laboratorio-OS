package netinvest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
)

// Options controls a guarded fetch.
type Options struct {
	QuarantineDir string        // where the payload is stored (created 0700)
	MaxBytes      int64         // download cap (default 64 MiB)
	Timeout       time.Duration // whole request (default 30s)
	MaxRedirects  int           // default 8
	AllowPrivate  bool          // lab networks only; default blocks private/loopback/metadata IPs
	Insecure      bool          // accept invalid TLS certificates (still recorded)
}

// Hop is one step of the redirect chain.
type Hop struct {
	URL         string `json:"url"`
	Status      int    `json:"status"`
	Location    string `json:"location,omitempty"`
	Server      string `json:"server,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}

// TLSInfo describes the leaf certificate.
type TLSInfo struct {
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	NotBefore  string   `json:"not_before"`
	NotAfter   string   `json:"not_after"`
	DaysLeft   int      `json:"days_left"`
	DNSNames   []string `json:"dns_names,omitempty"`
	SelfSigned bool     `json:"self_signed"`
	Version    string   `json:"tls_version"`
}

// Result is everything learned about a URL.
type Result struct {
	URL         *URLInfo         `json:"url"`
	Chain       []Hop            `json:"chain"`
	FinalURL    string           `json:"final_url"`
	Status      int              `json:"status"`
	ContentType string           `json:"content_type"`
	Disposition string           `json:"suggested_filename,omitempty"`
	TLS         *TLSInfo         `json:"tls,omitempty"`
	File        string           `json:"quarantine_file,omitempty"`
	Size        int64            `json:"size"`
	Truncated   bool             `json:"truncated,omitempty"`
	SHA256      string           `json:"sha256,omitempty"`
	Report      *report.Report   `json:"analysis,omitempty"`
	HTML        *HTMLInfo        `json:"html,omitempty"`
	Findings    []report.Finding `json:"findings"`
}

// BlockedIP reports whether ip is not a public unicast address.
func BlockedIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10 CGNAT
			return true
		}
		if v4[0] == 0 || v4[0] >= 240 {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
}

func guardedClient(opt Options) *http.Client {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		// Control runs with the ALREADY RESOLVED address, so DNS rebinding
		// and redirects to internal hosts cannot slip through.
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || (!opt.AllowPrivate && BlockedIP(ip)) {
				return fmt.Errorf("blocked connection to non-public address %s (SSRF protection)", host)
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy:               nil, // never via env proxies: the guard must see the real target
		DialContext:         d.DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: opt.Insecure, MinVersion: tls.VersionTLS10},
		DisableCompression:  true,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: opt.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Fetch downloads rawURL into the quarantine and analyses it. It never
// executes or renders anything and sends no cookies or referrer.
func Fetch(ctx context.Context, rawURL string, opt Options) (*Result, error) {
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = 64 << 20
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 30 * time.Second
	}
	if opt.MaxRedirects <= 0 {
		opt.MaxRedirects = 8
	}
	if opt.QuarantineDir == "" {
		return nil, errors.New("quarantine directory required")
	}
	info, err := CheckURL(rawURL)
	if err != nil {
		return nil, err
	}
	if info.Scheme != "http" && info.Scheme != "https" {
		return nil, fmt.Errorf("refusing to fetch scheme %q", info.Scheme)
	}
	res := &Result{URL: info, Findings: append([]report.Finding{}, info.Findings...)}
	add := func(sev, m string) { res.Findings = append(res.Findings, report.Finding{Severity: sev, Message: m}) }
	if opt.Insecure {
		add("info", "TLS certificate verification was disabled for this fetch")
	}

	client := guardedClient(opt)
	cur := info.Refanged
	var resp *http.Response
	for hop := 0; ; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			return res, err
		}
		req.Header.Set("User-Agent", "REA-Lab/0.1 (static analysis; no JS)")
		req.Header.Set("Accept", "*/*")
		resp, err = client.Do(req)
		if err != nil {
			return res, explain(err)
		}
		h := Hop{URL: Defang(cur), Status: resp.StatusCode, Server: resp.Header.Get("Server"), ContentType: resp.Header.Get("Content-Type")}
		loc := resp.Header.Get("Location")
		isRedirect := resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != ""
		if isRedirect {
			next, err := resolve(cur, loc)
			if err != nil {
				resp.Body.Close()
				return res, err
			}
			h.Location = Defang(next)
			res.Chain = append(res.Chain, h)
			resp.Body.Close()
			if hop+1 > opt.MaxRedirects {
				add("medium", fmt.Sprintf("stopped after %d redirects", opt.MaxRedirects))
				return res, errors.New("too many redirects")
			}
			if u, _ := url.Parse(next); u == nil || (u.Scheme != "http" && u.Scheme != "https") {
				add("high", "redirect to non-http scheme: "+Defang(next))
				return res, errors.New("redirect to unsupported scheme")
			}
			cur = next
			continue
		}
		res.Chain = append(res.Chain, h)
		break
	}
	defer resp.Body.Close()
	res.FinalURL, res.Status, res.ContentType = Defang(cur), resp.StatusCode, resp.Header.Get("Content-Type")
	if len(res.Chain) > 1 {
		add("info", fmt.Sprintf("%d redirects before the final response", len(res.Chain)-1))
		first, _ := url.Parse(info.Refanged)
		last, _ := url.Parse(cur)
		if first != nil && last != nil && !strings.EqualFold(first.Hostname(), last.Hostname()) {
			add("medium", "redirects to a different host: "+Defang(last.Hostname()))
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		res.TLS = tlsInfo(resp.TLS)
		if res.TLS.SelfSigned {
			add("medium", "self-signed TLS certificate")
		}
		if res.TLS.DaysLeft < 0 {
			add("medium", "expired TLS certificate")
		}
	}
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		if _, p, err := mime.ParseMediaType(cd); err == nil {
			res.Disposition = filepath.Base(p["filename"]) // data only; never used as a path
		}
	}
	if resp.StatusCode >= 400 {
		add("info", fmt.Sprintf("server answered HTTP %d", resp.StatusCode))
	}

	if err := store(resp.Body, opt, res); err != nil {
		return res, err
	}
	rep, err := analyzer.Analyze(res.File, analyzer.DefaultOptions())
	if err != nil {
		return res, err
	}
	res.Report = rep
	res.Findings = append(res.Findings, rep.Findings...)
	if rep.Type.Kind == "document" || strings.Contains(strings.ToLower(res.ContentType), "html") {
		if b, err := os.ReadFile(res.File); err == nil && looksHTML(b) {
			hi, hf := AnalyzeHTML(b, cur)
			res.HTML = hi
			res.Findings = append(res.Findings, hf...)
		}
	}
	crossCheck(res, cur, add)
	return res, nil
}

func resolve(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return b.ResolveReference(r).String(), nil
}

func explain(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "SSRF"):
		return err
	case strings.Contains(msg, "certificate"):
		return fmt.Errorf("%w (use -insecure to fetch anyway; the certificate is still reported)", err)
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "connection refused"), strings.Contains(msg, "network is unreachable"), strings.Contains(msg, "i/o timeout"):
		return fmt.Errorf("%w (is the network enabled? on the live ISO run: rea-net on)", err)
	}
	return err
}

// store streams the body into the quarantine, named by its hash.
func store(r io.Reader, opt Options, res *Result) error {
	if err := os.MkdirAll(opt.QuarantineDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(opt.QuarantineDir, ".dl-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, opt.MaxBytes+1))
	tmp.Close()
	if err != nil {
		os.Remove(tmpName)
		return err
	}
	if n > opt.MaxBytes {
		res.Truncated = true
		n = opt.MaxBytes
		_ = os.Truncate(tmpName, n)
		res.Findings = append(res.Findings, report.Finding{Severity: "info", Message: fmt.Sprintf("download truncated at %d bytes", opt.MaxBytes)})
		// the hash must describe the truncated bytes that are kept
		h.Reset()
		if f, err := os.Open(tmpName); err == nil {
			_, _ = io.Copy(h, f)
			f.Close()
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	final := filepath.Join(opt.QuarantineDir, sum[:16]+".bin")
	_ = os.Chmod(final, 0o600) // allow replacing a previous read-only copy
	if err := os.Rename(tmpName, final); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(final, 0o400); err != nil {
		return err
	}
	res.File, res.Size, res.SHA256 = final, n, sum
	return nil
}

func tlsInfo(cs *tls.ConnectionState) *TLSInfo {
	c := cs.PeerCertificates[0]
	v := map[uint16]string{tls.VersionTLS10: "TLS1.0", tls.VersionTLS11: "TLS1.1", tls.VersionTLS12: "TLS1.2", tls.VersionTLS13: "TLS1.3"}[cs.Version]
	return &TLSInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft: int(time.Until(c.NotAfter).Hours() / 24), DNSNames: c.DNSNames,
		SelfSigned: selfSigned(c), Version: v}
}

func selfSigned(c *x509.Certificate) bool {
	return c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil
}

func looksHTML(b []byte) bool {
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	l := strings.ToLower(string(b[:n]))
	return strings.Contains(l, "<html") || strings.Contains(l, "<!doctype html") || strings.Contains(l, "<head") || strings.Contains(l, "<body") || strings.Contains(l, "<form")
}

// crossCheck compares what the server claims with what the bytes are.
func crossCheck(res *Result, finalURL string, add func(sev, m string)) {
	if res.Report == nil {
		return
	}
	kind := res.Report.Type.Kind
	ct := strings.ToLower(res.ContentType)
	claimsData := strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "image/") || strings.Contains(ct, "pdf") || strings.Contains(ct, "json")
	if kind == "executable" && claimsData {
		add("high", fmt.Sprintf("served as %q but the bytes are an executable (%s)", res.ContentType, res.Report.Type.Name))
	}
	u, _ := url.Parse(finalURL)
	if u != nil {
		ext := strings.ToLower(path.Ext(u.Path))
		if docExt[ext] && (kind == "executable" || kind == "archive") {
			add("high", fmt.Sprintf("URL ends in %s but the content is %s (%s)", ext, kind, res.Report.Type.Name))
		}
	}
	if d := strings.ToLower(res.Disposition); d != "" {
		if e := path.Ext(d); riskyExt[e] {
			add("medium", "server suggests an executable filename: "+res.Disposition)
		}
	}
	if kind == "executable" || kind == "archive" || kind == "firmware" {
		add("info", "downloaded file is stored read-only in the quarantine; analyse it with rea analyze, never run it")
	}
}
