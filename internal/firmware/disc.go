package firmware

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// ISO describes an ISO 9660 image.
type ISO struct {
	SystemID    string      `json:"system_id"`
	VolumeID    string      `json:"volume_id"`
	Publisher   string      `json:"publisher,omitempty"`
	Preparer    string      `json:"preparer,omitempty"`
	Application string      `json:"application,omitempty"`
	Created     string      `json:"created,omitempty"`
	Blocks      uint32      `json:"blocks"`
	BlockSize   uint16      `json:"block_size"`
	DeclaredLen int64       `json:"declared_bytes"`
	Joliet      bool        `json:"joliet"`
	Boot        []BootEntry `json:"el_torito,omitempty"`
}

// BootEntry is an El Torito boot catalog entry.
type BootEntry struct {
	Platform string `json:"platform"`
	Bootable bool   `json:"bootable"`
	Media    string `json:"media"`
	LoadRBA  uint32 `json:"load_rba"`
	Sectors  uint16 `json:"sectors"`
}

// Partition is an MBR or GPT partition.
type Partition struct {
	Scheme   string `json:"scheme"`
	Index    int    `json:"index"`
	Type     string `json:"type"`
	Name     string `json:"name,omitempty"`
	StartLBA uint64 `json:"start_lba"`
	Sectors  uint64 `json:"sectors"`
	Bootable bool   `json:"bootable,omitempty"`
}

func trim(b []byte) string { return strings.TrimSpace(strings.Trim(string(b), "\x00")) }

// ParseISO reads the ISO 9660 volume descriptors. nil if not an ISO.
func ParseISO(r io.ReaderAt, size int64) *ISO {
	const sector = 2048
	var iso *ISO
	var catalog uint32
	for i := int64(16); i < 16+64 && (i+1)*sector <= size; i++ {
		d := make([]byte, sector)
		if _, err := r.ReadAt(d, i*sector); err != nil && err != io.EOF {
			break
		}
		if !bytes.Equal(d[1:6], []byte("CD001")) {
			break
		}
		switch d[0] {
		case 1:
			le := binary.LittleEndian
			iso = &ISO{
				SystemID: trim(d[8:40]), VolumeID: trim(d[40:72]),
				Blocks: le.Uint32(d[80:]), BlockSize: le.Uint16(d[128:]),
				Publisher: trim(d[318:446]), Preparer: trim(d[446:574]), Application: trim(d[574:702]),
				Created: fmtDate(d[813:830]),
			}
			iso.DeclaredLen = int64(iso.Blocks) * int64(iso.BlockSize)
		case 0:
			if bytes.HasPrefix(d[7:], []byte("EL TORITO SPECIFICATION")) {
				catalog = binary.LittleEndian.Uint32(d[71:])
			}
		case 2:
			if iso != nil {
				iso.Joliet = true
			}
		case 255:
			i = 1 << 30
		}
	}
	if iso == nil {
		return nil
	}
	if catalog != 0 && int64(catalog+1)*sector <= size {
		iso.Boot = parseCatalog(r, int64(catalog)*sector)
	}
	return iso
}

func fmtDate(b []byte) string {
	s := string(b[:16])
	if len(s) < 14 || strings.Trim(s, "0\x00") == "" {
		return ""
	}
	return fmt.Sprintf("%s-%s-%s %s:%s:%s", s[0:4], s[4:6], s[6:8], s[8:10], s[10:12], s[12:14])
}

func platform(p byte) string {
	switch p {
	case 0:
		return "x86 BIOS"
	case 1:
		return "PowerPC"
	case 2:
		return "Mac"
	case 0xef:
		return "UEFI"
	}
	return fmt.Sprintf("0x%02x", p)
}

func parseCatalog(r io.ReaderAt, off int64) []BootEntry {
	d := make([]byte, 2048)
	if _, err := r.ReadAt(d, off); err != nil && err != io.EOF {
		return nil
	}
	var out []BootEntry
	plat := "x86 BIOS"
	for i := 0; i+32 <= len(d); i += 32 {
		e := d[i : i+32]
		switch e[0] {
		case 0x01:
			plat = platform(e[1])
		case 0x90, 0x91:
			plat = platform(e[1])
		case 0x88, 0x00:
			if e[0] == 0 && i > 32 && allZero(e) {
				return out
			}
			if i < 32 {
				continue
			}
			media := map[byte]string{0: "no emulation", 1: "1.2M floppy", 2: "1.44M floppy", 3: "2.88M floppy", 4: "hard disk"}[e[1]&0xf]
			out = append(out, BootEntry{Platform: plat, Bootable: e[0] == 0x88, Media: media,
				Sectors: binary.LittleEndian.Uint16(e[6:]), LoadRBA: binary.LittleEndian.Uint32(e[8:])})
		}
	}
	return out
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// ParsePartitions reads GPT if present, else the MBR table.
func ParsePartitions(r io.ReaderAt, size int64) []Partition {
	if size < 1024 {
		return nil
	}
	hdr := make([]byte, 1024)
	if _, err := r.ReadAt(hdr, 0); err != nil && err != io.EOF {
		return nil
	}
	var parts []Partition
	le := binary.LittleEndian
	if bytes.Equal(hdr[512:520], []byte("EFI PART")) {
		lba := le.Uint64(hdr[512+72:])
		n := int(le.Uint32(hdr[512+80:]))
		sz := int(le.Uint32(hdr[512+84:]))
		if n > 256 {
			n = 256
		}
		if sz < 128 || sz > 1024 {
			return nil
		}
		for i := 0; i < n; i++ {
			e := make([]byte, sz)
			if _, err := r.ReadAt(e, int64(lba)*512+int64(i*sz)); err != nil && err != io.EOF {
				break
			}
			if allZero(e[:16]) {
				continue
			}
			u := make([]uint16, 0, 36)
			for j := 56; j+1 < 128 && j+1 < sz; j += 2 {
				c := le.Uint16(e[j:])
				if c == 0 {
					break
				}
				u = append(u, c)
			}
			parts = append(parts, Partition{Scheme: "GPT", Index: i + 1, Type: guid(e[:16]), Name: string(utf16.Decode(u)),
				StartLBA: le.Uint64(e[32:]), Sectors: le.Uint64(e[40:]) - le.Uint64(e[32:]) + 1})
		}
		return parts
	}
	if hdr[510] == 0x55 && hdr[511] == 0xaa {
		for i := 0; i < 4; i++ {
			e := hdr[0x1be+i*16 : 0x1be+i*16+16]
			if e[4] == 0 {
				continue
			}
			parts = append(parts, Partition{Scheme: "MBR", Index: i + 1, Type: fmt.Sprintf("0x%02x", e[4]),
				StartLBA: uint64(le.Uint32(e[8:])), Sectors: uint64(le.Uint32(e[12:])), Bootable: e[0] == 0x80})
		}
	}
	return parts
}

func guid(b []byte) string {
	le := binary.LittleEndian
	return fmt.Sprintf("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}
