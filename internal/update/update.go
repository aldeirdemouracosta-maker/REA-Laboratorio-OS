// Package update builds and applies signed offline update packages
// (tar.gz with manifest.json). Applying never runs anything from the package:
// it verifies the ed25519 signature, rejects downgrades, checks every file
// hash, allows only whitelisted destination folders, validates YARA rules,
// and installs atomically under a destination root.
package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/rules"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/trust"
)

const MaxFileSize = 256 << 20

var allowedDirs = []string{"rules", "bin", "docs"}

type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Name    string      `json:"name"`
	Version int         `json:"version"` // monotonic integer; higher = newer
	Notes   string      `json:"notes,omitempty"`
	Files   []FileEntry `json:"files"`
}

func validDest(p string) error {
	c := path.Clean(p)
	if c != p || p == "" || path.IsAbs(p) || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "../") || p == ".." {
		return fmt.Errorf("caminho inválido: %q", p)
	}
	top := strings.SplitN(p, "/", 2)
	if len(top) != 2 {
		return fmt.Errorf("arquivo fora de pasta permitida: %q", p)
	}
	for _, d := range allowedDirs {
		if top[0] == d {
			return nil
		}
	}
	return fmt.Errorf("pasta não permitida em atualização: %q (permitidas: %v)", p, allowedDirs)
}

// Build packs the files under srcDir (only allowed folders) into a package.
func Build(srcDir, name string, version int, notes string) ([]byte, error) {
	m := Manifest{Name: name, Version: version, Notes: notes}
	blobs := map[string][]byte{}
	for _, d := range allowedDirs {
		root := filepath.Join(srcDir, d)
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if fi.IsDir() {
				return nil
			}
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s: só arquivos regulares (sem links/dispositivos)", p)
			}
			rel, _ := filepath.Rel(srcDir, p)
			rel = filepath.ToSlash(rel)
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			m.Files = append(m.Files, FileEntry{rel, hex.EncodeToString(h[:]), int64(len(b))})
			blobs[rel] = b
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(m.Files) == 0 {
		return nil, errors.New("nada para empacotar (use as pastas rules/, bin/, docs/)")
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	mb, _ := json.MarshalIndent(m, "", "  ")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	put := func(n string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := put("manifest.json", mb); err != nil {
		return nil, err
	}
	for _, f := range m.Files {
		if err := put("files/"+f.Path, blobs[f.Path]); err != nil {
			return nil, err
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes(), nil
}

// Read parses a package in memory, enforcing structure and hashes.
func Read(pkg []byte) (*Manifest, map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(pkg))
	if err != nil {
		return nil, nil, err
	}
	tr := tar.NewReader(gz)
	var m *Manifest
	data := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if h.Typeflag != tar.TypeReg {
			return nil, nil, fmt.Errorf("entrada não permitida no pacote: %q", h.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, MaxFileSize+1))
		if err != nil || len(b) > MaxFileSize {
			return nil, nil, errors.New("arquivo grande demais no pacote")
		}
		if h.Name == "manifest.json" {
			m = &Manifest{}
			if err := json.Unmarshal(b, m); err != nil {
				return nil, nil, err
			}
		} else if rel, ok := strings.CutPrefix(h.Name, "files/"); ok {
			data[rel] = b
		} else {
			return nil, nil, fmt.Errorf("entrada inesperada: %q", h.Name)
		}
	}
	if m == nil {
		return nil, nil, errors.New("manifest.json ausente")
	}
	if len(m.Files) != len(data) {
		return nil, nil, errors.New("manifesto e conteúdo não conferem")
	}
	for _, f := range m.Files {
		if err := validDest(f.Path); err != nil {
			return nil, nil, err
		}
		b, ok := data[f.Path]
		if !ok {
			return nil, nil, fmt.Errorf("arquivo ausente: %s", f.Path)
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != f.SHA256 || int64(len(b)) != f.Size {
			return nil, nil, fmt.Errorf("hash não confere: %s", f.Path)
		}
	}
	return m, data, nil
}

func versionFile(dest string) string { return filepath.Join(dest, "version") }

// Installed returns the installed update version under dest (0 if none).
func Installed(dest string) int {
	b, err := os.ReadFile(versionFile(dest))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// Apply verifies and installs pkg under dest. Nothing is installed unless
// everything verifies. dryRun only verifies.
func Apply(pkg []byte, sig, pubKey string, dest string, dryRun bool) (*Manifest, error) {
	if err := trust.Verify(pubKey, sig, pkg); err != nil {
		return nil, err
	}
	m, data, err := Read(pkg)
	if err != nil {
		return nil, err
	}
	if cur := Installed(dest); m.Version <= cur {
		return m, fmt.Errorf("versão %d não é mais nova que a instalada (%d): downgrade/replay recusado", m.Version, cur)
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "rules/") && strings.HasSuffix(f.Path, ".yar") {
			if _, err := rules.Parse(string(data[f.Path])); err != nil {
				return m, fmt.Errorf("regra inválida %s: %w", f.Path, err)
			}
		}
	}
	if dryRun {
		return m, nil
	}
	// Stage everything first, then rename into place.
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return m, err
	}
	stage, err := os.MkdirTemp(dest, ".stage-")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(stage)
	for _, f := range m.Files {
		p := filepath.Join(stage, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return m, err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(f.Path, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(p, data[f.Path], mode); err != nil {
			return m, err
		}
	}
	for _, f := range m.Files {
		to := filepath.Join(dest, filepath.FromSlash(f.Path))
		if fi, err := os.Lstat(to); err == nil && !fi.Mode().IsRegular() {
			return m, fmt.Errorf("destino não é arquivo regular: %s", to)
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return m, err
		}
		if err := os.Rename(filepath.Join(stage, filepath.FromSlash(f.Path)), to); err != nil {
			return m, err
		}
	}
	return m, os.WriteFile(versionFile(dest), []byte(strconv.Itoa(m.Version)+"\n"), 0o644)
}
