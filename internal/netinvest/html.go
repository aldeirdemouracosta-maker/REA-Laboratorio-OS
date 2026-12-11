package netinvest

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
)

// HTMLInfo is a static (no rendering, no JS execution) look at a page.
type HTMLInfo struct {
	Title         string   `json:"title,omitempty"`
	Forms         int      `json:"forms"`
	PasswordForms int      `json:"password_forms"`
	FormTargets   []string `json:"form_targets,omitempty"`
	Scripts       int      `json:"scripts"`
	ExternalHosts []string `json:"external_hosts,omitempty"`
	Iframes       int      `json:"iframes"`
	MetaRefresh   string   `json:"meta_refresh,omitempty"`
	Links         int      `json:"links"`
	Obfuscation   []string `json:"obfuscation,omitempty"`
}

var (
	reTitle   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reForm    = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	reAction  = regexp.MustCompile(`(?is)action\s*=\s*["']?([^"'\s>]+)`)
	rePass    = regexp.MustCompile(`(?is)<input\b[^>]*type\s*=\s*["']?password`)
	reScript  = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	reSrc     = regexp.MustCompile(`(?is)src\s*=\s*["']?([^"'\s>]+)`)
	reIframe  = regexp.MustCompile(`(?is)<iframe\b([^>]*)>`)
	reMeta    = regexp.MustCompile(`(?is)<meta\b[^>]*http-equiv\s*=\s*["']?refresh[^>]*content\s*=\s*["']([^"']*)`)
	reHref    = regexp.MustCompile(`(?is)\bhref\s*=`)
	reHidden  = regexp.MustCompile(`(?is)(width|height)\s*=\s*["']?0\b|display\s*:\s*none|visibility\s*:\s*hidden`)
	reB64     = regexp.MustCompile(`[A-Za-z0-9+/=]{500,}`)
	obfTokens = []string{"eval(", "atob(", "unescape(", "document.write(", "fromcharcode", "string.fromcharcode", "\\x", "function(p,a,c,k,e"}
)

// AnalyzeHTML inspects up to the first 2 MiB of a page.
func AnalyzeHTML(body []byte, pageURL string) (*HTMLInfo, []report.Finding) {
	if len(body) > 2<<20 {
		body = body[:2<<20]
	}
	s := string(body)
	base, _ := url.Parse(pageURL)
	info := &HTMLInfo{}
	var fs []report.Finding
	add := func(sev, m string) { fs = append(fs, report.Finding{Severity: sev, Message: m}) }
	ext := map[string]bool{}
	external := func(raw string) (string, bool) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || base == nil {
			return "", false
		}
		return strings.ToLower(u.Hostname()), !strings.EqualFold(u.Hostname(), base.Hostname())
	}

	if m := reTitle.FindStringSubmatch(s); m != nil {
		info.Title = strings.TrimSpace(strings.Join(strings.Fields(m[1]), " "))
		if len(info.Title) > 200 {
			info.Title = info.Title[:200]
		}
	}
	for _, f := range reForm.FindAllString(s, -1) {
		info.Forms++
		if m := reAction.FindStringSubmatch(f); m != nil {
			info.FormTargets = append(info.FormTargets, m[1])
			if h, ok := external(m[1]); ok {
				ext[h] = true
				add("medium", "form posts to another host: "+h)
			}
		}
	}
	info.PasswordForms = len(rePass.FindAllString(s, -1))
	if info.PasswordForms > 0 {
		sev := "info"
		for _, t := range info.FormTargets {
			if _, ok := external(t); ok {
				sev = "high"
			}
		}
		add(sev, "page asks for a password (possible credential phishing)")
	}
	for _, m := range reScript.FindAllStringSubmatch(s, -1) {
		info.Scripts++
		if sm := reSrc.FindStringSubmatch(m[1]); sm != nil {
			if h, ok := external(sm[1]); ok {
				ext[h] = true
			}
		}
	}
	for _, m := range reIframe.FindAllStringSubmatch(s, -1) {
		info.Iframes++
		if reHidden.MatchString(m[1]) {
			add("medium", "hidden iframe")
		}
	}
	if m := reMeta.FindStringSubmatch(s); m != nil {
		info.MetaRefresh = m[1]
		add("medium", "meta refresh redirect: "+m[1])
	}
	info.Links = len(reHref.FindAllStringIndex(s, -1))
	low := strings.ToLower(s)
	for _, t := range obfTokens {
		if strings.Contains(low, t) {
			info.Obfuscation = append(info.Obfuscation, t)
		}
	}
	if reB64.MatchString(s) {
		info.Obfuscation = append(info.Obfuscation, "long base64 blob")
	}
	if len(info.Obfuscation) >= 2 {
		add("medium", "script obfuscation indicators: "+strings.Join(info.Obfuscation, ", "))
	}
	for h := range ext {
		info.ExternalHosts = append(info.ExternalHosts, h)
	}
	return info, fs
}
