package extract

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func write(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func mkZip(t *testing.T, build func(w *zip.Writer)) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	build(w)
	w.Close()
	return b.Bytes()
}

func outside(t *testing.T, dest string, names ...string) {
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(dest), n)); err == nil {
			t.Fatalf("%s was created OUTSIDE the destination", n)
		}
	}
}

func TestZipTraversalSymlinkDuplicate(t *testing.T) {
	data := mkZip(t, func(w *zip.Writer) {
		for _, n := range []string{"ok/a.txt", "../evil.txt", "/abs.txt", `sub\..\..\evil2.txt`, "dup.txt", "dup.txt"} {
			f, _ := w.Create(n)
			f.Write([]byte("data-" + n))
		}
		h := &zip.FileHeader{Name: "link"}
		h.SetMode(os.ModeSymlink | 0o777)
		f, _ := w.CreateHeader(h)
		f.Write([]byte("/etc/passwd"))
	})
	dest := filepath.Join(t.TempDir(), "out")
	res, err := Extract(context.Background(), write(t, data), Options{Dest: dest})
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "zip" || res.Files != 3 { // ok/a.txt + dup.txt + dup.txt.dup1
		t.Fatalf("files=%d %+v", res.Files, res.Entries)
	}
	outside(t, dest, "evil.txt", "abs.txt", "evil2.txt")
	if _, err := os.Lstat(filepath.Join(dest, "link")); err == nil {
		t.Fatal("symlink must never be created")
	}
	st, _ := os.Stat(filepath.Join(dest, "ok", "a.txt"))
	if st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v", st.Mode())
	}
	var sawLink, sawTrav, sawDup bool
	for _, e := range res.Entries {
		sawLink = sawLink || (e.Type == "symlink" && e.Target == "/etc/passwd")
	}
	for _, w := range res.Warnings {
		sawTrav = sawTrav || strings.Contains(w, "traversal") || strings.Contains(w, "absolute")
		sawDup = sawDup || strings.Contains(w, "duplicate")
	}
	if !sawLink || !sawTrav || !sawDup {
		t.Fatalf("missing records: link=%v trav=%v dup=%v %v", sawLink, sawTrav, sawDup, res.Warnings)
	}
	if res.Entries[0].SHA256 == "" {
		t.Fatal("hash missing")
	}
}

func TestTarGzSpecialFiles(t *testing.T) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	tw.WriteHeader(&tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: "bin/su", Typeflag: tar.TypeReg, Mode: 0o4755, Size: 3})
	tw.Write([]byte("abc"))
	tw.WriteHeader(&tar.Header{Name: "etc-link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"})
	tw.WriteHeader(&tar.Header{Name: "hard", Typeflag: tar.TypeLink, Linkname: "bin/su"})
	tw.WriteHeader(&tar.Header{Name: "dev/null", Typeflag: tar.TypeChar})
	tw.WriteHeader(&tar.Header{Name: "../../escape", Typeflag: tar.TypeReg, Size: 1})
	tw.Write([]byte("x"))
	tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw.Bytes())
	zw.Close()
	dest := filepath.Join(t.TempDir(), "out")
	res, err := Extract(context.Background(), write(t, gz.Bytes()), Options{Dest: dest})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dest, "bin", "su"))
	if err != nil || st.Mode()&os.ModeSetuid != 0 || st.Mode().Perm() != 0o400 {
		t.Fatalf("setuid must be dropped: %v %v", st, err)
	}
	for _, n := range []string{"etc-link", "hard", "dev/null"} {
		if _, err := os.Lstat(filepath.Join(dest, n)); err == nil {
			t.Fatalf("%s must not exist", n)
		}
	}
	outside(t, dest, "escape")
	if res.Files != 1 || res.Skipped < 3 {
		t.Fatalf("%+v", res)
	}
	joined := strings.Join(res.Warnings, "|")
	if !strings.Contains(joined, "setuid") {
		t.Fatalf("setuid not reported: %s", joined)
	}
}

func TestLimits(t *testing.T) {
	bomb := mkZip(t, func(w *zip.Writer) {
		f, _ := w.Create("zeros.bin")
		f.Write(make([]byte, 10<<20))
	})
	res, err := Extract(context.Background(), write(t, bomb), Options{Dest: filepath.Join(t.TempDir(), "o"), MaxTotal: 1 << 20, MaxFileSize: 64 << 20})
	if err != nil || !strings.Contains(res.Truncated, "total size limit") || res.Files != 0 {
		t.Fatalf("bomb not stopped: %+v %v", res, err)
	}
	many := mkZip(t, func(w *zip.Writer) {
		for i := 0; i < 5; i++ {
			f, _ := w.Create(string(rune('a'+i)) + ".txt")
			f.Write([]byte("x"))
		}
	})
	res, _ = Extract(context.Background(), write(t, many), Options{Dest: filepath.Join(t.TempDir(), "o"), MaxFiles: 2})
	if res.Files != 2 || !strings.Contains(res.Truncated, "file count") {
		t.Fatalf("%+v", res)
	}
	one := mkZip(t, func(w *zip.Writer) { f, _ := w.Create("big"); f.Write(make([]byte, 3<<20)) })
	res, _ = Extract(context.Background(), write(t, one), Options{Dest: filepath.Join(t.TempDir(), "o"), MaxFileSize: 1 << 20})
	if res.Files != 0 || res.Skipped != 1 {
		t.Fatalf("per-file limit: %+v", res)
	}
}

func TestOffsetAndDest(t *testing.T) {
	z := mkZip(t, func(w *zip.Writer) { f, _ := w.Create("in.txt"); f.Write([]byte("inside")) })
	img := append(bytes.Repeat([]byte{0xff}, 4096), z...)
	p := write(t, img)
	if got := Detect(bytes.NewReader(img), int64(len(img)), 4096); got != "zip" {
		t.Fatalf("detect %q", got)
	}
	dest := filepath.Join(t.TempDir(), "o")
	if _, err := Extract(context.Background(), p, Options{Dest: dest}); err == nil {
		t.Fatal("offset 0 is not an archive")
	}
	os.RemoveAll(dest)
	res, err := Extract(context.Background(), p, Options{Dest: dest, Offset: 4096})
	if err != nil || res.Files != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := Extract(context.Background(), p, Options{Dest: dest, Offset: 4096}); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("non-empty dest must be refused: %v", err)
	}
}

// The squashfs path trusts an external tool, so what matters is that the
// output is sanitised: symlinks, FIFOs and setuid bits must not survive.
func TestSquashfsOutputSanitised(t *testing.T) {
	var gotArgs []string
	fake := func(ctx context.Context, args []string) error {
		gotArgs = args
		root := args[len(args)-2] // value after -d
		os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte("root:x"), 0o644)
		os.WriteFile(filepath.Join(root, "su"), []byte("elf"), 0o755)
		os.Chmod(filepath.Join(root, "su"), 0o4755)
		os.Symlink("/etc/shadow", filepath.Join(root, "etc", "shadow"))
		syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644)
		return nil
	}
	src := write(t, append([]byte("hsqs"), make([]byte, 100)...))
	dest := filepath.Join(t.TempDir(), "o")
	res, err := Extract(context.Background(), src, Options{Dest: dest, Runner: fake})
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "squashfs" || !strings.Contains(strings.Join(gotArgs, " "), "-no-xattrs") {
		t.Fatalf("%v %s", gotArgs, res.Format)
	}
	root := filepath.Join(dest, "rootfs")
	if _, err := os.Lstat(filepath.Join(root, "etc", "shadow")); err == nil {
		t.Fatal("symlink survived")
	}
	if _, err := os.Lstat(filepath.Join(root, "pipe")); err == nil {
		t.Fatal("fifo survived")
	}
	st, _ := os.Stat(filepath.Join(root, "su"))
	if st.Mode()&os.ModeSetuid != 0 || st.Mode().Perm() != 0o400 {
		t.Fatalf("setuid survived: %v", st.Mode())
	}
	if res.Files != 2 {
		t.Fatalf("files %d: %+v", res.Files, res.Entries)
	}
}
