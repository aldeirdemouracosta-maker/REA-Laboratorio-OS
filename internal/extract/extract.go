// Package extract unpacks archives and embedded filesystems into an isolated
// directory without ever trusting their contents: no path traversal, no
// symlinks, devices or setuid bits are ever created, extracted files are
// read-only and hashed, and hard limits stop decompression bombs.
package extract

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Entry is one item of the manifest.
type Entry struct {
	Path   string `json:"path"`
	Type   string `json:"type"` // file, dir, symlink, device, skipped
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"link_target,omitempty"`
	Mode   string `json:"orig_mode,omitempty"`
	Note   string `json:"note,omitempty"`
}

// Result describes what was extracted.
type Result struct {
	Format    string   `json:"format"`
	Dest      string   `json:"dest"`
	Files     int      `json:"files"`
	Dirs      int      `json:"dirs"`
	Skipped   int      `json:"skipped"`
	Bytes     int64    `json:"bytes"`
	Truncated string   `json:"truncated,omitempty"` // reason extraction stopped early
	Warnings  []string `json:"warnings,omitempty"`
	Entries   []Entry  `json:"entries"`
}

// Runner runs the external unsquashfs; replaceable in tests.
type Runner func(ctx context.Context, args []string) error

// Options controls an extraction.
type Options struct {
	Dest        string        // must not exist or be empty
	Offset      int64         // start of the filesystem inside the file
	Format      string        // auto, zip, tar, squashfs
	MaxFiles    int           // default 20000
	MaxTotal    int64         // default 2 GiB
	MaxFileSize int64         // default 512 MiB
	Timeout     time.Duration // external tools, default 5 min
	Runner      Runner
}

const maxManifest = 5000

type state struct {
	opt Options
	res *Result
}

func (o *Options) defaults() {
	if o.MaxFiles <= 0 {
		o.MaxFiles = 20000
	}
	if o.MaxTotal <= 0 {
		o.MaxTotal = 2 << 30
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = 512 << 20
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	if o.Format == "" {
		o.Format = "auto"
	}
}

// Detect identifies the format at offset.
func Detect(r io.ReaderAt, size, offset int64) string {
	head := make([]byte, 512)
	n, _ := r.ReadAt(head, offset)
	head = head[:n]
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return "zip"
	case bytes.HasPrefix(head, []byte("hsqs")), bytes.HasPrefix(head, []byte("sqsh")):
		return "squashfs"
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return "tar" // tar.gz; verified while reading
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return "tar"
	}
	return ""
}

// Extract unpacks srcPath. It returns a (possibly partial) Result.
func Extract(ctx context.Context, srcPath string, opt Options) (*Result, error) {
	opt.defaults()
	if opt.Dest == "" {
		return nil, errors.New("destination directory required")
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if opt.Offset < 0 || opt.Offset >= st.Size() {
		return nil, errors.New("offset outside the file")
	}
	format := opt.Format
	if format == "auto" {
		if format = Detect(f, st.Size(), opt.Offset); format == "" {
			return nil, errors.New("no supported archive/filesystem found at that offset (zip, tar[.gz], squashfs)")
		}
	}
	if err := prepareDest(opt.Dest); err != nil {
		return nil, err
	}
	s := &state{opt: opt, res: &Result{Format: format, Dest: opt.Dest}}
	sec := io.NewSectionReader(f, opt.Offset, st.Size()-opt.Offset)
	switch format {
	case "zip":
		err = s.zip(sec, sec.Size())
	case "tar":
		err = s.tar(sec)
	case "squashfs":
		err = s.squash(ctx, srcPath)
	default:
		err = fmt.Errorf("unsupported format %q", format)
	}
	return s.res, err
}

func prepareDest(dest string) error {
	if es, err := os.ReadDir(dest); err == nil {
		if len(es) > 0 {
			return fmt.Errorf("destination %s is not empty", dest)
		}
		return nil
	}
	return os.MkdirAll(dest, 0o700)
}

// safeJoin maps an archive member name to a path strictly inside dest.
func safeJoin(dest, name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", errors.New("NUL in name")
	}
	n := strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(n, "/") || (len(n) > 1 && n[1] == ':') {
		return "", errors.New("absolute path")
	}
	for _, c := range strings.Split(n, "/") {
		if c == ".." {
			return "", errors.New("path traversal (..)")
		}
	}
	clean := filepath.Clean(filepath.FromSlash(n))
	if clean == "." || clean == "" {
		return "", errors.New("empty path")
	}
	p := filepath.Join(dest, clean)
	if !strings.HasPrefix(p, filepath.Clean(dest)+string(filepath.Separator)) {
		return "", errors.New("escapes destination")
	}
	return p, nil
}

func (s *state) add(e Entry) {
	switch e.Type {
	case "file":
		s.res.Files++
		s.res.Bytes += e.Size
	case "dir":
		s.res.Dirs++
	default:
		s.res.Skipped++
	}
	if len(s.res.Entries) < maxManifest {
		s.res.Entries = append(s.res.Entries, e)
	}
}

func (s *state) skip(name, typ, why string, target string) {
	s.add(Entry{Path: name, Type: typ, Target: target, Note: why})
	if typ == "skipped" {
		s.res.Warnings = append(s.res.Warnings, fmt.Sprintf("%s: %s", name, why))
	}
}

var errLimit = errors.New("limit reached")

func (s *state) stop(why string) error {
	if s.res.Truncated == "" {
		s.res.Truncated = why
	}
	return errLimit
}

// writeFile stores one member, enforcing limits; the file is created
// exclusively (never overwrites), read-only, without exec/setuid bits.
func (s *state) writeFile(name string, src io.Reader, declared int64, origMode string) error {
	if s.res.Files >= s.opt.MaxFiles {
		return s.stop(fmt.Sprintf("file count limit (%d)", s.opt.MaxFiles))
	}
	if declared > s.opt.MaxFileSize {
		s.skip(name, "skipped", fmt.Sprintf("declared size %d exceeds per-file limit", declared), "")
		return nil
	}
	p, err := safeJoin(s.opt.Dest, name)
	if err != nil {
		s.skip(name, "skipped", err.Error(), "")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	out, final, err := createExclusive(p)
	if err != nil {
		return err
	}
	if final != p {
		s.res.Warnings = append(s.res.Warnings, fmt.Sprintf("duplicate member %q stored as %s", name, filepath.Base(final)))
	}
	h := sha256.New()
	budget := s.opt.MaxTotal - s.res.Bytes
	limit := s.opt.MaxFileSize
	if budget < limit {
		limit = budget
	}
	n, cerr := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, limit+1))
	out.Close()
	if cerr != nil {
		os.Remove(final)
		return cerr
	}
	if n > limit {
		os.Remove(final)
		if limit == budget {
			return s.stop(fmt.Sprintf("total size limit (%d bytes)", s.opt.MaxTotal))
		}
		s.skip(name, "skipped", "real size exceeds per-file limit (possible bomb)", "")
		return nil
	}
	if err := os.Chmod(final, 0o400); err != nil {
		return err
	}
	rel, _ := filepath.Rel(s.opt.Dest, final)
	s.add(Entry{Path: rel, Type: "file", Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), Mode: origMode})
	return nil
}

func createExclusive(p string) (*os.File, string, error) {
	for i := 0; i < 1000; i++ {
		q := p
		if i > 0 {
			q = fmt.Sprintf("%s.dup%d", p, i)
		}
		f, err := os.OpenFile(q, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, q, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("too many duplicate names")
}

func (s *state) mkdir(name string) {
	p, err := safeJoin(s.opt.Dest, name)
	if err != nil {
		s.skip(name, "skipped", err.Error(), "")
		return
	}
	if os.MkdirAll(p, 0o700) == nil {
		rel, _ := filepath.Rel(s.opt.Dest, p)
		s.add(Entry{Path: rel, Type: "dir"})
	}
}

func (s *state) zip(r io.ReaderAt, size int64) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		mode := f.Mode()
		switch {
		case f.FileInfo().IsDir():
			s.mkdir(f.Name)
		case mode&fs.ModeSymlink != 0:
			rc, err := f.Open()
			target := ""
			if err == nil {
				b, _ := io.ReadAll(io.LimitReader(rc, 4096))
				rc.Close()
				target = string(b)
			}
			s.skip(f.Name, "symlink", "symlinks are never created", target)
		case !mode.IsRegular():
			s.skip(f.Name, "device", "special file not created", "")
		case f.Flags&1 != 0:
			s.skip(f.Name, "skipped", "encrypted entry", "")
		default:
			rc, err := f.Open()
			if err != nil {
				s.skip(f.Name, "skipped", err.Error(), "")
				continue
			}
			err = s.writeFile(f.Name, rc, int64(f.UncompressedSize64), mode.String())
			rc.Close()
			if err != nil {
				return s.finish(err)
			}
		}
	}
	return nil
}

func (s *state) tar(r io.Reader) error {
	br := bufioPeek(r)
	if b, _ := br.Peek(2); len(b) == 2 && b[0] == 0x1f && b[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		return s.tarStream(gz)
	}
	return s.tarStream(br)
}

func (s *state) tarStream(r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		om := fs.FileMode(h.Mode).String()
		switch h.Typeflag {
		case tar.TypeDir:
			s.mkdir(h.Name)
		case tar.TypeReg:
			if h.Mode&0o6000 != 0 {
				s.res.Warnings = append(s.res.Warnings, fmt.Sprintf("%s: had setuid/setgid bit (%s), cleared", h.Name, om))
			}
			if err := s.writeFile(h.Name, tr, h.Size, om); err != nil {
				return s.finish(err)
			}
		case tar.TypeSymlink, tar.TypeLink:
			s.skip(h.Name, "symlink", "links are never created", h.Linkname)
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			s.skip(h.Name, "device", "special file not created", "")
		default:
			s.skip(h.Name, "skipped", fmt.Sprintf("unsupported tar type %q", h.Typeflag), "")
		}
	}
}

// finish turns a limit stop into a successful partial result.
func (s *state) finish(err error) error {
	if errors.Is(err, errLimit) {
		return nil
	}
	return err
}

func (s *state) squash(ctx context.Context, src string) error {
	run := s.opt.Runner
	if run == nil {
		run = defaultRunner
	}
	out := filepath.Join(s.opt.Dest, "rootfs") // unsquashfs wants a path that does not exist
	args := []string{"-no-xattrs", "-no-progress", "-o", fmt.Sprint(s.opt.Offset), "-d", out, src}
	ctx, cancel := context.WithTimeout(ctx, s.opt.Timeout)
	defer cancel()
	// Watch the output size so a squashfs bomb cannot fill the disk.
	over := make(chan struct{})
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if dirSize(out) > s.opt.MaxTotal {
					close(over)
					cancel()
					return
				}
			}
		}
	}()
	err := run(ctx, args)
	select {
	case <-over:
		s.res.Truncated = fmt.Sprintf("total size limit (%d bytes)", s.opt.MaxTotal)
		err = nil
	default:
	}
	if err != nil {
		return fmt.Errorf("unsquashfs: %w", err)
	}
	return s.sanitize(out)
}

func defaultRunner(ctx context.Context, args []string) error {
	bin, err := exec.LookPath("unsquashfs")
	if err != nil {
		return errors.New("unsquashfs not found (install squashfs-tools; it ships on the REA live ISO)")
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if un, err := exec.LookPath("unshare"); err == nil { // no network, own user namespace
		if exec.Command(un, "-rn", "true").Run() == nil {
			cmd = exec.CommandContext(ctx, un, append([]string{"-rn", "--", bin}, args...)...)
		}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out[:min(len(out), 500)])))
	}
	return nil
}

func dirSize(root string) int64 {
	var n int64
	filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if i, err := d.Info(); err == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return n
}

// sanitize walks what an external tool produced and removes everything we
// refuse to keep: symlinks (never followed), devices, FIFOs, sockets; it
// clears special mode bits and records hashes.
func (s *state) sanitize(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		rel, _ := filepath.Rel(s.opt.Dest, p)
		info, err := os.Lstat(p) // Lstat: never follow
		if err != nil {
			return nil
		}
		switch m := info.Mode(); {
		case m&fs.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			os.Remove(p)
			s.skip(rel, "symlink", "removed (symlinks are never kept)", t)
		case m.IsDir():
			os.Chmod(p, 0o700)
			s.add(Entry{Path: rel, Type: "dir"})
		case m.IsRegular():
			if s.res.Files >= s.opt.MaxFiles {
				os.Remove(p)
				s.stop(fmt.Sprintf("file count limit (%d)", s.opt.MaxFiles))
				return nil
			}
			if m&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
				s.res.Warnings = append(s.res.Warnings, fmt.Sprintf("%s: had setuid/setgid bit, cleared", rel))
			}
			os.Chmod(p, 0o400)
			e := Entry{Path: rel, Type: "file", Size: info.Size(), Mode: m.String()}
			if info.Size() <= s.opt.MaxFileSize {
				if f, err := os.Open(p); err == nil {
					h := sha256.New()
					io.Copy(h, f)
					f.Close()
					e.SHA256 = hex.EncodeToString(h.Sum(nil))
				}
			}
			s.add(e)
		default:
			os.Remove(p)
			s.skip(rel, "device", "special file removed", "")
		}
		return nil
	})
}
