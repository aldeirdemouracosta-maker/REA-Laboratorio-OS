// Package archive analyses ZIP containers (including APK/JAR) without ever
// extracting anything to disk. Entry contents are only streamed through a
// hash with a hard size cap, so zip bombs cannot exhaust memory or disk.
package archive

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"path"
	"sort"
	"strings"
	"unicode/utf16"
)

const (
	maxHashBytes    = 64 << 20 // per-entry decompression cap
	maxEntriesShown = 500
	bombRatio       = 100.0
)

// Entry describes one archive member.
type Entry struct {
	Name       string `json:"name"`
	Size       uint64 `json:"size"`
	Compressed uint64 `json:"compressed"`
	Method     string `json:"method"`
	SHA256     string `json:"sha256,omitempty"`
	Encrypted  bool   `json:"encrypted,omitempty"`
}

// APK holds Android-specific findings.
type APK struct {
	HasManifest  bool     `json:"has_manifest"`
	DexFiles     []string `json:"dex_files,omitempty"`
	NativeABIs   []string `json:"native_abis,omitempty"`
	NativeLibs   int      `json:"native_libs"`
	Signatures   []string `json:"signatures,omitempty"`
	Permissions  []string `json:"permissions,omitempty"`
	HasResources bool     `json:"has_resources_arsc"`
	Package      string   `json:"package,omitempty"`
}

// Info is the analysis result for a ZIP container.
type Info struct {
	Flavor           string   `json:"flavor"` // zip, apk, jar, docx/office, ...
	EntryCount       int      `json:"entry_count"`
	TotalSize        uint64   `json:"total_uncompressed"`
	TotalCompressed  uint64   `json:"total_compressed"`
	Comment          string   `json:"comment,omitempty"`
	Entries          []Entry  `json:"entries"`
	EntriesTruncated bool     `json:"entries_truncated,omitempty"`
	Nested           []string `json:"nested_archives,omitempty"`
	APK              *APK     `json:"apk,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

// Parse analyses r as a ZIP. It returns (nil, nil) if r is not a ZIP.
func Parse(r io.ReaderAt, size int64) (*Info, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, nil
	}
	in := &Info{Flavor: "zip", Comment: zr.Comment, EntryCount: len(zr.File)}
	names := map[string]*zip.File{}
	for _, f := range zr.File {
		names[f.Name] = f
		in.TotalSize += f.UncompressedSize64
		in.TotalCompressed += f.CompressedSize64
		e := Entry{Name: f.Name, Size: f.UncompressedSize64, Compressed: f.CompressedSize64,
			Method: methodName(f.Method), Encrypted: f.Flags&0x1 != 0}
		if !f.FileInfo().IsDir() && !e.Encrypted && f.UncompressedSize64 <= maxHashBytes {
			e.SHA256 = hashEntry(f)
		}
		if len(in.Entries) < maxEntriesShown {
			in.Entries = append(in.Entries, e)
		} else {
			in.EntriesTruncated = true
		}
		in.checkEntry(f, e)
	}
	if in.TotalCompressed > 0 {
		if ratio := float64(in.TotalSize) / float64(in.TotalCompressed); ratio > bombRatio {
			in.warn("overall compression ratio %.0f:1 (possible zip bomb)", ratio)
		}
	}
	in.Flavor = flavor(names)
	if in.Flavor == "apk" {
		in.APK = analyseAPK(zr, names)
	}
	sort.Strings(in.Nested)
	return in, nil
}

func (in *Info) warn(format string, a ...any) {
	in.Warnings = append(in.Warnings, sprintf(format, a...))
}

func (in *Info) checkEntry(f *zip.File, e Entry) {
	n := f.Name
	if strings.HasPrefix(n, "/") || strings.Contains(n, "../") || strings.Contains(n, `..\`) || strings.Contains(n, `\`) && strings.Contains(n, "..") {
		in.warn("path traversal in entry name: %q (zip-slip)", n)
	}
	if e.Encrypted {
		in.warn("encrypted entry: %q", n)
	}
	if f.UncompressedSize64 > maxHashBytes {
		in.warn("entry %q is %d bytes uncompressed; not hashed", n, f.UncompressedSize64)
	}
	if f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > uint64(bombRatio) && f.UncompressedSize64 > 1<<20 {
		in.warn("entry %q has ratio %d:1", n, f.UncompressedSize64/f.CompressedSize64)
	}
	switch strings.ToLower(path.Ext(n)) {
	case ".zip", ".jar", ".apk", ".gz", ".7z", ".rar", ".tar", ".dex", ".so", ".exe", ".dll", ".elf":
		in.Nested = append(in.Nested, n)
	}
}

func flavor(names map[string]*zip.File) string {
	has := func(n string) bool { _, ok := names[n]; return ok }
	switch {
	case has("AndroidManifest.xml") && (has("classes.dex") || has("resources.arsc")):
		return "apk"
	case has("META-INF/MANIFEST.MF"):
		return "jar"
	case has("[Content_Types].xml"):
		return "ooxml (docx/xlsx/pptx)"
	case has("mimetype"):
		return "odf/epub"
	}
	return "zip"
}

func analyseAPK(zr *zip.Reader, names map[string]*zip.File) *APK {
	a := &APK{}
	abis := map[string]bool{}
	for _, f := range zr.File {
		n := f.Name
		switch {
		case n == "AndroidManifest.xml":
			a.HasManifest = true
		case n == "resources.arsc":
			a.HasResources = true
		case strings.HasPrefix(n, "classes") && strings.HasSuffix(n, ".dex") && !strings.Contains(n, "/"):
			a.DexFiles = append(a.DexFiles, n)
		case strings.HasPrefix(n, "lib/") && strings.HasSuffix(n, ".so"):
			a.NativeLibs++
			if p := strings.Split(n, "/"); len(p) >= 3 {
				abis[p[1]] = true
			}
		case strings.HasPrefix(n, "META-INF/") && (strings.HasSuffix(n, ".RSA") || strings.HasSuffix(n, ".DSA") || strings.HasSuffix(n, ".EC")):
			a.Signatures = append(a.Signatures, n)
		}
	}
	for k := range abis {
		a.NativeABIs = append(a.NativeABIs, k)
	}
	sort.Strings(a.NativeABIs)
	sort.Strings(a.DexFiles)
	if f := names["AndroidManifest.xml"]; f != nil {
		if data := readCapped(f, 8<<20); data != nil {
			a.Permissions, a.Package = manifestInfo(data)
		}
	}
	return a
}

func hashEntry(f *zip.File) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(rc, maxHashBytes+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readCapped(f *zip.File, max int64) []byte {
	rc, err := f.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max))
	if err != nil {
		return nil
	}
	return b
}

func methodName(m uint16) string {
	switch m {
	case zip.Store:
		return "stored"
	case zip.Deflate:
		return "deflate"
	}
	return sprintf("method-%d", m)
}

// manifestInfo extracts permissions and the package name from a *binary*
// AndroidManifest.xml (AXML) by reading its string pool. Plain-text XML is
// handled as a fallback.
func manifestInfo(data []byte) (perms []string, pkg string) {
	strs := axmlStrings(data)
	if strs == nil {
		strs = strings.FieldsFunc(string(data), func(r rune) bool { return r == '"' || r == '<' || r == '>' || r == ' ' })
	}
	seen := map[string]bool{}
	for _, s := range strs {
		if (strings.HasPrefix(s, "android.permission.") || strings.HasPrefix(s, "com.android.") && strings.Contains(s, ".permission.") ||
			strings.HasPrefix(s, "com.google.android.") && strings.Contains(s, "permission")) && !seen[s] {
			seen[s] = true
			perms = append(perms, s)
		}
	}
	sort.Strings(perms)
	// The package name is the first string shaped like a Java package
	// that is not a framework namespace; good enough for triage.
	for _, s := range strs {
		if strings.Count(s, ".") >= 2 && !strings.HasPrefix(s, "android.") && !strings.HasPrefix(s, "http") &&
			!strings.Contains(s, " ") && !strings.Contains(s, "/") && s == strings.ToLower(s) && !strings.Contains(s, "permission") {
			pkg = s
			break
		}
	}
	return perms, pkg
}

// axmlStrings parses the string pool chunk of a binary XML file.
func axmlStrings(b []byte) []string {
	if len(b) < 8 || binary.LittleEndian.Uint16(b) != 0x0003 {
		return nil
	}
	le := binary.LittleEndian
	off := int(le.Uint16(b[2:])) // header size of the file chunk
	if off+28 > len(b) || le.Uint16(b[off:]) != 0x0001 {
		return nil
	}
	count := int(le.Uint32(b[off+8:]))
	flags := le.Uint32(b[off+16:])
	strStart := off + int(le.Uint32(b[off+20:]))
	hdr := off + int(le.Uint16(b[off+2:]))
	utf8 := flags&(1<<8) != 0
	if count < 0 || count > 1<<20 || hdr+count*4 > len(b) {
		return nil
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		p := strStart + int(le.Uint32(b[hdr+i*4:]))
		if p < 0 || p+2 > len(b) {
			out = append(out, "")
			continue
		}
		if utf8 {
			_, n1 := lenUTF8(b[p:])
			l, n2 := lenUTF8(b[p+n1:])
			s := p + n1 + n2
			if s+l > len(b) {
				out = append(out, "")
				continue
			}
			out = append(out, string(b[s:s+l]))
		} else {
			l := int(le.Uint16(b[p:]))
			q := 2
			if l&0x8000 != 0 && p+4 <= len(b) {
				l = (l&0x7fff)<<16 | int(le.Uint16(b[p+2:]))
				q = 4
			}
			if p+q+l*2 > len(b) {
				out = append(out, "")
				continue
			}
			u := make([]uint16, l)
			for j := range u {
				u[j] = le.Uint16(b[p+q+j*2:])
			}
			out = append(out, string(utf16.Decode(u)))
		}
	}
	return out
}

func lenUTF8(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 1
	}
	if b[0]&0x80 != 0 && len(b) > 1 {
		return int(b[0]&0x7f)<<8 | int(b[1]), 2
	}
	return int(b[0]), 1
}
