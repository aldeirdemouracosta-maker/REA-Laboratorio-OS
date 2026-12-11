// Package firmware analyses firmware images, ROM dumps and disc images
// (ISO 9660 / El Torito / MBR / GPT) strictly read-only, binwalk-style.
package firmware

import (
	"bytes"
	"io"
	"math"
	"sort"
)

// Hit is a signature found at a given offset.
type Hit struct {
	Offset int64  `json:"offset"`
	Name   string `json:"name"`
}

// Region is a contiguous high-entropy range.
type Region struct {
	Start   int64   `json:"start"`
	End     int64   `json:"end"`
	Entropy float64 `json:"entropy"`
}

type signature struct {
	name     string
	magic    []byte
	validate func(b []byte) bool // b starts at the match; may be short at EOF
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

var signatures = []signature{
	{"gzip", []byte{0x1f, 0x8b, 0x08}, func(b []byte) bool { return len(b) > 3 && b[3]&0xe0 == 0 }},
	{"bzip2", []byte("BZh"), func(b []byte) bool {
		return len(b) >= 10 && b[3] >= '1' && b[3] <= '9' && bytes.Equal(b[4:10], []byte{0x31, 0x41, 0x59, 0x26, 0x53, 0x59})
	}},
	{"xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0}, nil},
	{"zip", []byte("PK\x03\x04"), func(b []byte) bool { return len(b) > 4 && b[4] <= 63 }},
	{"7-zip", []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, nil},
	{"SquashFS (LE)", []byte("hsqs"), func(b []byte) bool { return len(b) > 30 && b[28] >= 1 && b[28] <= 4 && b[29] == 0 }},
	{"SquashFS (BE)", []byte("sqsh"), func(b []byte) bool { return len(b) > 30 && b[28] == 0 && b[29] >= 1 && b[29] <= 4 }},
	{"cramfs", []byte{0x45, 0x3d, 0xcd, 0x28}, nil},
	{"ELF", []byte("\x7fELF"), func(b []byte) bool { return len(b) > 5 && (b[4] == 1 || b[4] == 2) && (b[5] == 1 || b[5] == 2) }},
	{"U-Boot uImage", []byte{0x27, 0x05, 0x19, 0x56}, nil},
	{"Device Tree Blob/FIT", []byte{0xd0, 0x0d, 0xfe, 0xed}, func(b []byte) bool { return len(b) > 24 && be32(b[20:]) >= 1 && be32(b[20:]) <= 17 }},
	{"Android boot image", []byte("ANDROID!"), nil},
	{"UBI", []byte("UBI#"), nil},
	{"UEFI firmware volume", []byte("_FVH"), nil},
	{"Intel Flash Descriptor", []byte{0x5a, 0xa5, 0xf0, 0x0f}, nil},
	{"SMBIOS entry point", []byte("_SM_"), nil},
	{"SMBIOS3 entry point", []byte("_SM3_"), nil},
	{"PCI IRQ routing table", []byte("$PIR"), nil},
	{"PnP BIOS header", []byte("$PnP"), nil},
	{"ISO 9660 descriptor", []byte("\x01CD001\x01"), nil},
	{"RAR", []byte("Rar!\x1a\x07"), nil},
	{"SQLite", []byte("SQLite format 3\x00"), nil},
	{"PNG", []byte("\x89PNG\r\n\x1a\n"), nil},
	{"PE header", []byte("PE\x00\x00"), func(b []byte) bool {
		return len(b) > 5 && (b[4] == 0x4c || b[4] == 0x64) && (b[5] == 0x01 || b[5] == 0x86 || b[5] == 0xaa)
	}},
	{"BIOS vendor: AMI", []byte("AMIBIOS"), nil},
	{"BIOS vendor: American Megatrends", []byte("American Megatrends"), nil},
	{"BIOS vendor: Award", []byte("Award Software"), nil},
	{"BIOS vendor: Phoenix", []byte("Phoenix Technologies"), nil},
	{"EDK II / UEFI string", []byte("EDK II"), nil},
	{"Linux kernel banner", []byte("Linux version "), nil},
	{"U-Boot banner", []byte("U-Boot 2"), nil},
}

const (
	chunk      = 4 << 20
	overlap    = 64
	maxHits    = 1000
	maxPerSig  = 150
	entBlock   = 64 << 10
	entHigh    = 7.5
	maxRegions = 50
)

// Scan searches the whole image for known signatures.
func Scan(r io.ReaderAt, size int64) ([]Hit, bool, error) {
	var hits []Hit
	perSig := make([]int, len(signatures))
	truncated := false
	buf := make([]byte, chunk+overlap)
	for base := int64(0); base < size; base += chunk {
		n, err := r.ReadAt(buf, base)
		if err != nil && err != io.EOF {
			return hits, truncated, err
		}
		data := buf[:n]
		limit := n
		if base+int64(n) < size { // not last chunk: tail belongs to next chunk
			limit = chunk
		}
		for i, s := range signatures {
			from := 0
			for {
				k := bytes.Index(data[from:], s.magic)
				if k < 0 {
					break
				}
				pos := from + k
				from = pos + 1
				if pos >= limit {
					break
				}
				end := pos + overlap
				if end > n {
					end = n
				}
				if s.validate != nil && !s.validate(data[pos:end]) {
					continue
				}
				if perSig[i] >= maxPerSig || len(hits) >= maxHits {
					truncated = true
					continue
				}
				perSig[i]++
				hits = append(hits, Hit{Offset: base + int64(pos), Name: s.name})
			}
		}
	}
	sort.Slice(hits, func(a, b int) bool { return hits[a].Offset < hits[b].Offset })
	return hits, truncated, nil
}

// EntropyRegions returns merged ranges whose 64 KiB blocks are all
// above 7.5 bits/byte: typically compressed or encrypted payloads.
func EntropyRegions(r io.ReaderAt, size int64) ([]Region, error) {
	var regs []Region
	buf := make([]byte, entBlock)
	var cur *Region
	var sum float64
	var blocks int
	flush := func() {
		if cur != nil {
			cur.Entropy = sum / float64(blocks)
			if len(regs) < maxRegions {
				regs = append(regs, *cur)
			}
			cur, sum, blocks = nil, 0, 0
		}
	}
	for off := int64(0); off < size; off += entBlock {
		n, err := r.ReadAt(buf, off)
		if err != nil && err != io.EOF {
			return regs, err
		}
		if n < entBlock/4 { // ignore tiny tail
			break
		}
		h := blockEntropy(buf[:n])
		if h > entHigh {
			if cur == nil {
				cur = &Region{Start: off}
			}
			cur.End = off + int64(n)
			sum += h
			blocks++
		} else {
			flush()
		}
	}
	flush()
	return regs, nil
}

func blockEntropy(b []byte) float64 {
	var c [256]int
	for _, v := range b {
		c[v]++
	}
	var h float64
	for _, k := range c {
		if k > 0 {
			p := float64(k) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h
}
