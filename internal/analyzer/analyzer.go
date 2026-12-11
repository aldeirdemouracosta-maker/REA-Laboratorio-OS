// Package analyzer orchestrates read-only analysis of a single file.
package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/archive"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/binfmt"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/entropy"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/filetype"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/firmware"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/hashing"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/rules"
)

// Version is overridden at release time: -ldflags "-X github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer.Version=vX.Y.Z".
var Version = "0.1.0"

// Options tunes the analysis.
type Options struct {
	Rules      *rules.RuleSet // nil = built-in rules plus $REA_RULES_DIR (colon-separated)
	MinString  int            // minimum string length
	MaxStrings int            // max strings kept in the report
}

// DefaultOptions returns sane defaults.
func DefaultOptions() Options { return Options{MinString: 6, MaxStrings: 200} }

// Analyze opens path strictly read-only and builds a Report. The original
// file is never written to; it is also re-hashed after analysis to prove it
// was not modified.
func Analyze(path string, opt Options) (*report.Report, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	abs, _ := filepath.Abs(path)

	rep := &report.Report{
		Tool:        "REA Core",
		Version:     Version,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		File: report.FileInfo{
			Path: abs, Name: st.Name(), Size: st.Size(),
			Mode: st.Mode().String(), ModTime: st.ModTime().UTC().Format(time.RFC3339),
		},
		ReadOnly: true,
	}

	sec := func(r *os.File) *sectionReader { return &sectionReader{f: r} }

	if rep.Hashes, _, err = hashing.Compute(sec(f).fresh()); err != nil {
		return nil, fmt.Errorf("hashing: %w", err)
	}
	rep.Type = filetype.Detect(f, st.Size())
	if rep.Entropy, err = entropy.Shannon(sec(f).fresh()); err != nil {
		return nil, fmt.Errorf("entropy: %w", err)
	}
	rep.Findings = findings(rep)
	if k := rep.Type.Kind; k == "firmware" || k == "unknown" {
		fi, err := firmware.Analyze(f, st.Size())
		if err != nil {
			return nil, fmt.Errorf("firmware: %w", err)
		}
		rep.Firmware = fi
		rep.Findings = append(rep.Findings, firmwareFindings(fi)...)
	}
	if ai, err := archive.Parse(f, st.Size()); err == nil && ai != nil {
		rep.Archive = ai
		rep.Findings = append(rep.Findings, archiveFindings(ai)...)
	}
	if bi, err := binfmt.Parse(f); err == nil && bi != nil {
		rep.Binary = bi
		rep.Findings = append(rep.Findings, binaryFindings(bi)...)
	}

	strs, total, err := entropy.Strings(sec(f).fresh(), opt.MinString, opt.MaxStrings)
	if err != nil {
		return nil, fmt.Errorf("strings: %w", err)
	}
	rep.Strings, rep.StringsTotal = strs, total

	rs, rerr := ruleSet(opt)
	if rerr != nil {
		rep.Findings = append(rep.Findings, report.Finding{Severity: "medium", Message: "rules not applied: " + rerr.Error()})
	}
	if rs != nil {
		ms, err := rs.Scan(f, st.Size())
		if err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		rep.Rules = ms
		for _, m := range ms {
			msg := "rule " + m.Rule
			if m.Description != "" {
				msg += ": " + m.Description
			}
			rep.Findings = append(rep.Findings, report.Finding{Severity: m.Severity, Message: msg})
		}
	}

	// Integrity proof: hash again and compare.
	after, _, err := hashing.Compute(sec(f).fresh())
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	rep.IntegrityVerified = after.SHA256 == rep.Hashes.SHA256
	if !rep.IntegrityVerified {
		rep.Findings = append(rep.Findings, report.Finding{Severity: "high",
			Message: "file changed during analysis (hash mismatch)"})
	}
	return rep, nil
}

func findings(r *report.Report) []report.Finding {
	var out []report.Finding
	switch {
	case r.File.Size == 0:
		out = append(out, report.Finding{Severity: "info", Message: "file is empty"})
	case r.Entropy > 7.5 && r.Type.Kind != "archive" && r.Type.Kind != "media" && r.Type.Kind != "image":
		out = append(out, report.Finding{Severity: "medium",
			Message: fmt.Sprintf("very high entropy (%.2f bits/byte): possibly packed, encrypted or compressed", r.Entropy)})
	case r.Entropy < 1.0 && r.File.Size > 4096:
		out = append(out, report.Finding{Severity: "info",
			Message: fmt.Sprintf("very low entropy (%.2f): mostly padding or repeated data", r.Entropy)})
	}
	if r.Type.Kind == "unknown" {
		out = append(out, report.Finding{Severity: "info", Message: "type not recognised by signature table"})
	}
	return out
}

// sectionReader gives each pass a fresh reader from offset 0.
type sectionReader struct{ f *os.File }

func (s *sectionReader) fresh() *os.File {
	_, _ = s.f.Seek(0, 0)
	return s.f
}

func binaryFindings(bi *binfmt.Info) []report.Finding {
	var out []report.Finding
	for _, n := range bi.Notes {
		out = append(out, report.Finding{Severity: "medium", Message: n})
	}
	have := map[string]bool{}
	for _, i := range bi.Imports {
		have[i] = true
	}
	for _, s := range binfmt.SuspiciousImports {
		if have[s] {
			out = append(out, report.Finding{Severity: "info", Message: "uses potentially sensitive API: " + s})
		}
	}
	if bi.Format == "ELF" && bi.Stripped { // PE rarely carries COFF symbols; not a signal
		out = append(out, report.Finding{Severity: "info", Message: "no symbol table (stripped)"})
	}
	return out
}

func archiveFindings(ai *archive.Info) []report.Finding {
	var out []report.Finding
	for _, w := range ai.Warnings {
		out = append(out, report.Finding{Severity: "medium", Message: w})
	}
	if a := ai.APK; a != nil {
		if len(a.Signatures) == 0 {
			out = append(out, report.Finding{Severity: "medium", Message: "APK has no v1 signature file in META-INF (may use v2+ scheme or be unsigned)"})
		}
		if !a.HasManifest {
			out = append(out, report.Finding{Severity: "medium", Message: "APK without AndroidManifest.xml"})
		}
		for _, p := range a.Permissions {
			switch p {
			case "android.permission.READ_SMS", "android.permission.SEND_SMS", "android.permission.RECORD_AUDIO",
				"android.permission.BIND_DEVICE_ADMIN", "android.permission.SYSTEM_ALERT_WINDOW",
				"android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.READ_CONTACTS",
				"android.permission.BIND_ACCESSIBILITY_SERVICE":
				out = append(out, report.Finding{Severity: "info", Message: "sensitive permission: " + p})
			}
		}
	}
	return out
}

func firmwareFindings(fi *firmware.Info) []report.Finding {
	var out []report.Finding
	add := func(sev, m string) { out = append(out, report.Finding{Severity: sev, Message: m}) }
	if iso := fi.ISO; iso != nil {
		var bios, uefi bool
		for _, e := range iso.Boot {
			bios = bios || e.Platform == "x86 BIOS"
			uefi = uefi || e.Platform == "UEFI"
		}
		switch {
		case bios && uefi:
			add("info", "ISO boots on BIOS and UEFI (El Torito)")
		case bios:
			add("info", "ISO boots on BIOS only")
		case uefi:
			add("info", "ISO boots on UEFI only")
		default:
			add("info", "ISO has no El Torito boot entry (data disc)")
		}
		if len(fi.Partitions) > 0 {
			add("info", "ISO also carries a partition table (hybrid, can be written to USB)")
		}
	}
	counts := map[string]int{}
	for _, h := range fi.Hits {
		counts[h.Name]++
	}
	for _, n := range []string{"SquashFS (LE)", "SquashFS (BE)", "cramfs", "UBI", "UEFI firmware volume", "Intel Flash Descriptor", "Android boot image", "U-Boot uImage", "Device Tree Blob/FIT"} {
		if c := counts[n]; c > 0 {
			add("info", fmt.Sprintf("embedded %s (%d occurrence(s))", n, c))
		}
	}
	if len(fi.HighEntropy) > 0 {
		add("medium", fmt.Sprintf("%d high-entropy region(s): compressed or encrypted payload", len(fi.HighEntropy)))
	}
	return out
}

var (
	defaultRulesOnce sync.Once
	defaultRules     *rules.RuleSet
	defaultRulesErr  error
)

// ruleSet returns the rules to apply. A broken user rules directory never
// disables the built-in rules: they are returned together with the error.
func ruleSet(opt Options) (*rules.RuleSet, error) {
	if opt.Rules != nil {
		return opt.Rules, nil
	}
	defaultRulesOnce.Do(func() {
		rs, err := rules.Builtin()
		if err != nil {
			defaultRulesErr = err
			return
		}
		for _, d := range filepath.SplitList(os.Getenv("REA_RULES_DIR")) {
			if d == "" {
				continue
			}
			extra, err := rules.LoadDir(d)
			if err != nil {
				defaultRulesErr = err
				continue
			}
			rs.Merge(extra)
		}
		defaultRules = rs
	})
	return defaultRules, defaultRulesErr
}
