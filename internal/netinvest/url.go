// Package netinvest investigates URLs and remote files without ever
// executing or rendering them: lexical URL checks (offline), and a guarded
// fetch that stores the payload in a read-only quarantine and analyses it.
package netinvest

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
)

// URLInfo is the offline (no network) analysis of a URL.
type URLInfo struct {
	Input    string           `json:"input"`
	Refanged string           `json:"refanged"`
	Defanged string           `json:"defanged"` // safe to paste in chats and reports
	Scheme   string           `json:"scheme"`
	Host     string           `json:"host"`
	Port     string           `json:"port,omitempty"`
	Path     string           `json:"path"`
	Findings []report.Finding `json:"findings"`
}

var refangReplacer = strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[:]", ":", "[://]", "://", "[dot]", ".", "(dot)", ".", "[@]", "@")

// Refang undoes the usual "defanging" analysts apply (hxxp, [.]).
func Refang(s string) string {
	s = strings.TrimSpace(s)
	s = refangReplacer.Replace(s)
	low := strings.ToLower(s)
	for _, p := range []string{"hxxps://", "hxxp://", "hxxps[:]//", "hXXp://"} {
		if strings.HasPrefix(low, strings.ToLower(p)) {
			return "http" + s[len("hxxp"):]
		}
	}
	return s
}

// Defang makes a URL inert for display.
func Defang(u string) string {
	u = strings.Replace(u, "http", "hxxp", 1)
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		end := strings.IndexAny(rest, "/?#")
		host := rest
		tail := ""
		if end >= 0 {
			host, tail = rest[:end], rest[end:]
		}
		u = u[:i+3] + strings.ReplaceAll(host, ".", "[.]") + tail
	}
	return u
}

var (
	shorteners = map[string]bool{"bit.ly": true, "t.co": true, "tinyurl.com": true, "goo.gl": true, "is.gd": true, "ow.ly": true, "buff.ly": true, "rebrand.ly": true, "cutt.ly": true, "shorturl.at": true}
	riskyTLDs  = map[string]bool{"zip": true, "mov": true, "tk": true, "ml": true, "ga": true, "cf": true, "gq": true, "top": true, "xyz": true, "click": true, "work": true}
	riskyExt   = map[string]bool{".exe": true, ".scr": true, ".bat": true, ".cmd": true, ".ps1": true, ".vbs": true, ".js": true, ".jse": true, ".jar": true, ".apk": true, ".msi": true, ".dll": true, ".iso": true, ".img": true, ".lnk": true, ".hta": true, ".docm": true, ".xlsm": true, ".pptm": true, ".com": true, ".sh": true}
	docExt     = map[string]bool{".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".txt": true, ".mp3": true, ".mp4": true}
	numericIP  = regexp.MustCompile(`^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$`)
	lureWords  = []string{"login", "signin", "secure", "verify", "account", "update", "wallet", "bank", "paypal", "password"}
)

// CheckURL analyses a URL lexically. It performs NO network access.
func CheckURL(raw string) (*URLInfo, error) {
	ref := Refang(raw)
	u, err := url.Parse(ref)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, errors.New("URL needs a scheme and host (e.g. https://example.com/x)")
	}
	info := &URLInfo{Input: raw, Refanged: ref, Defanged: Defang(ref), Scheme: strings.ToLower(u.Scheme),
		Host: strings.ToLower(u.Hostname()), Port: u.Port(), Path: u.EscapedPath()}
	add := func(sev, msg string) {
		info.Findings = append(info.Findings, report.Finding{Severity: sev, Message: msg})
	}

	switch info.Scheme {
	case "http":
		add("info", "unencrypted HTTP")
	case "https":
	case "javascript", "data", "file", "vbscript":
		add("high", "dangerous scheme: "+info.Scheme)
	default:
		add("medium", "unusual scheme: "+info.Scheme)
	}
	if u.User != nil {
		add("high", "credentials/userinfo in URL (the text before '@' is not the real host; classic phishing trick)")
	}
	h := info.Host
	if ip := net.ParseIP(h); ip != nil {
		add("medium", "host is an IP address: "+h)
	} else if numericIP.MatchString(h) {
		add("high", "obfuscated numeric IP host (decimal/hex/octal): "+h)
	}
	if h != "" && !isASCII(h) {
		add("medium", "non-ASCII (IDN) host: possible homograph lookalike")
	}
	for _, l := range strings.Split(h, ".") {
		if strings.HasPrefix(l, "xn--") {
			add("medium", "punycode label "+l+": check for lookalike characters")
			break
		}
	}
	if shorteners[h] {
		add("info", "URL shortener: the real destination is hidden")
	}
	if i := strings.LastIndexByte(h, '.'); i >= 0 && riskyTLDs[h[i+1:]] {
		add("info", "TLD often abused: ."+h[i+1:])
	}
	if strings.Count(h, ".") >= 4 {
		add("info", "many subdomain levels")
	}
	for _, w := range lureWords {
		if strings.Contains(h, w) {
			add("info", "lure keyword in host: "+w)
			break
		}
	}
	if p := info.Port; p != "" && p != "80" && p != "443" {
		add("info", "non-standard port "+p)
	}
	if len(ref) > 200 {
		add("info", fmt.Sprintf("very long URL (%d chars)", len(ref)))
	}
	if strings.Contains(strings.ToLower(ref), "%00") {
		add("medium", "encoded NUL byte (%00)")
	}
	base := strings.ToLower(path.Base(u.Path))
	ext := path.Ext(base)
	if riskyExt[ext] {
		add("medium", "downloads a potentially executable file type: "+ext)
	}
	if ext != "" && riskyExt[ext] {
		if stem := strings.TrimSuffix(base, ext); docExt[path.Ext(stem)] {
			add("high", "double extension (document name hiding an executable): "+base)
		}
	}
	return info, nil
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}
