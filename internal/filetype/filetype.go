// Package filetype identifies files by magic signatures.
package filetype

import (
	"bytes"
	"io"
	"unicode/utf8"
)

// Info describes a detected file type.
type Info struct {
	Name string `json:"name"`
	MIME string `json:"mime"`
	Kind string `json:"kind"` // executable, archive, image, firmware, document, media, unknown
}

type sig struct {
	offset int64
	magic  []byte
	info   Info
}

var sigs = []sig{
	{0, []byte("\x7fELF"), Info{"ELF executable/library", "application/x-elf", "executable"}},
	{0, []byte("MZ"), Info{"PE/DOS executable (MZ)", "application/vnd.microsoft.portable-executable", "executable"}},
	{0, []byte{0xcf, 0xfa, 0xed, 0xfe}, Info{"Mach-O 64-bit", "application/x-mach-binary", "executable"}},
	{0, []byte{0xce, 0xfa, 0xed, 0xfe}, Info{"Mach-O 32-bit", "application/x-mach-binary", "executable"}},
	{0, []byte{0xca, 0xfe, 0xba, 0xbe}, Info{"Mach-O universal / Java class", "application/octet-stream", "executable"}},
	{0, []byte("dex\n"), Info{"Android DEX", "application/vnd.android.dex", "executable"}},
	{0, []byte("ANDROID!"), Info{"Android boot image", "application/octet-stream", "firmware"}},
	{0, []byte("\x00asm"), Info{"WebAssembly", "application/wasm", "executable"}},
	{0, []byte("hsqs"), Info{"SquashFS (little-endian)", "application/octet-stream", "firmware"}},
	{0, []byte("sqsh"), Info{"SquashFS (big-endian)", "application/octet-stream", "firmware"}},
	{0, []byte{0x85, 0x19, 0x01, 0x20}, Info{"UBIFS/JFFS2 node", "application/octet-stream", "firmware"}},
	{0, []byte("UBI#"), Info{"UBI image", "application/octet-stream", "firmware"}},
	{0, []byte{0x27, 0x05, 0x19, 0x56}, Info{"U-Boot uImage", "application/octet-stream", "firmware"}},
	{0, []byte{0xd0, 0x0d, 0xfe, 0xed}, Info{"Device Tree Blob / FIT image", "application/octet-stream", "firmware"}},
	{0, []byte("PK\x03\x04"), Info{"ZIP archive (also APK/JAR/DOCX)", "application/zip", "archive"}},
	{0, []byte("PK\x05\x06"), Info{"ZIP archive (empty)", "application/zip", "archive"}},
	{0, []byte{0x1f, 0x8b}, Info{"gzip", "application/gzip", "archive"}},
	{0, []byte("BZh"), Info{"bzip2", "application/x-bzip2", "archive"}},
	{0, []byte{0xfd, '7', 'z', 'X', 'Z', 0}, Info{"xz", "application/x-xz", "archive"}},
	{0, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, Info{"7-Zip", "application/x-7z-compressed", "archive"}},
	{0, []byte("Rar!\x1a\x07"), Info{"RAR", "application/vnd.rar", "archive"}},
	{257, []byte("ustar"), Info{"tar", "application/x-tar", "archive"}},
	{0, []byte("%PDF-"), Info{"PDF document", "application/pdf", "document"}},
	{0, []byte("SQLite format 3\x00"), Info{"SQLite database", "application/vnd.sqlite3", "document"}},
	{0, []byte("\x89PNG\r\n\x1a\n"), Info{"PNG image", "image/png", "image"}},
	{0, []byte{0xff, 0xd8, 0xff}, Info{"JPEG image", "image/jpeg", "image"}},
	{0, []byte("GIF8"), Info{"GIF image", "image/gif", "image"}},
	{4, []byte("ftyp"), Info{"MP4/MOV (ISO base media)", "video/mp4", "media"}},
	{0, []byte{0x1a, 0x45, 0xdf, 0xa3}, Info{"Matroska/WebM", "video/x-matroska", "media"}},
	{0, []byte("RIFF"), Info{"RIFF container (AVI/WAV/WebP)", "application/octet-stream", "media"}},
	{0, []byte("OggS"), Info{"Ogg", "application/ogg", "media"}},
	{0, []byte("ID3"), Info{"MP3 (ID3)", "audio/mpeg", "media"}},
	{0x8001, []byte("CD001"), Info{"ISO 9660 image", "application/x-iso9660-image", "firmware"}},
	{0x200, []byte("EFI PART"), Info{"GPT disk image", "application/octet-stream", "firmware"}},
	{0x1fe, []byte{0x55, 0xaa}, Info{"MBR disk image / boot sector", "application/octet-stream", "firmware"}},
	{0, []byte("_FVH"), Info{"UEFI firmware volume", "application/octet-stream", "firmware"}},
	{0x28, []byte("_FVH"), Info{"UEFI firmware volume", "application/octet-stream", "firmware"}},
	{0, []byte{0xaa, 0x55}, Info{"Option ROM / BIOS ROM", "application/octet-stream", "firmware"}},
}

var unknown = Info{"Unknown binary/data", "application/octet-stream", "unknown"}

// Detect inspects r and returns the best-matching type. The first match in
// the signature table wins; more specific signatures are listed before
// generic ones (e.g. the MBR check precedes nothing weaker than itself).
func Detect(r io.ReaderAt, size int64) Info {
	for _, s := range sigs {
		if s.offset+int64(len(s.magic)) > size {
			continue
		}
		buf := make([]byte, len(s.magic))
		if _, err := r.ReadAt(buf, s.offset); err != nil && err != io.EOF {
			continue
		}
		if bytes.Equal(buf, s.magic) {
			return s.info
		}
	}
	if looksLikeText(r, size) {
		return Info{"Text", "text/plain", "document"}
	}
	return unknown
}

func looksLikeText(r io.ReaderAt, size int64) bool {
	if size == 0 {
		return false
	}
	n := int64(4096)
	if size < n {
		n = size
	}
	buf := make([]byte, n)
	if _, err := r.ReadAt(buf, 0); err != nil && err != io.EOF {
		return false
	}
	for _, b := range buf {
		if b == 0 || (b < 0x09) || (b > 0x0d && b < 0x20) {
			return false
		}
	}
	// Flash dumps are full of 0xff; real text must also be valid UTF-8
	// (a multibyte rune cut at the end of the sample is tolerated).
	for i := 0; i < 3 && len(buf) > 0; i++ {
		if utf8.Valid(buf) {
			return true
		}
		buf = buf[:len(buf)-1]
	}
	return false
}
