package firmware

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func buildImage() []byte {
	img := make([]byte, 20*2048+512<<10)
	// MBR: one bootable partition, type 0x83
	img[510], img[511] = 0x55, 0xaa
	e := img[0x1be:]
	e[0], e[4] = 0x80, 0x83
	binary.LittleEndian.PutUint32(e[8:], 2048)
	binary.LittleEndian.PutUint32(e[12:], 4096)
	// PVD at sector 16
	pvd := img[16*2048:]
	pvd[0] = 1
	copy(pvd[1:], "CD001")
	pvd[6] = 1
	copy(pvd[8:40], "LINUX")
	copy(pvd[40:72], "REA_LIVE")
	binary.LittleEndian.PutUint32(pvd[80:], 100)
	binary.LittleEndian.PutUint16(pvd[128:], 2048)
	copy(pvd[813:], "2026121100000000")
	// Boot record at sector 17 -> catalog at sector 18
	br := img[17*2048:]
	br[0] = 0
	copy(br[1:], "CD001")
	br[6] = 1
	copy(br[7:], "EL TORITO SPECIFICATION")
	binary.LittleEndian.PutUint32(br[71:], 18)
	// terminator at sector 19? keep 18 for catalog, terminator at 19 (order matters: scan stops at 255)
	copy(img[19*2048+1:], "CD001")
	img[19*2048] = 255
	cat := img[18*2048:]
	cat[0], cat[1], cat[30], cat[31] = 1, 0, 0x55, 0xaa // validation, x86
	cat[32], cat[33] = 0x88, 0
	binary.LittleEndian.PutUint16(cat[38:], 4)
	binary.LittleEndian.PutUint32(cat[40:], 30)
	cat[64], cat[65] = 0x91, 0xef // section header UEFI
	cat[96], cat[97] = 0x88, 0
	binary.LittleEndian.PutUint32(cat[104:], 40)
	// squashfs + random (high entropy) payload
	copy(img[20*2048:], "hsqs")
	img[20*2048+28] = 4
	rand.Read(img[21*2048+100<<10:])
	return img
}

func TestAnalyzeSyntheticISO(t *testing.T) {
	img := buildImage()
	in, err := Analyze(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatal(err)
	}
	if in.ISO == nil || in.ISO.VolumeID != "REA_LIVE" || in.ISO.Created != "2026-12-11 00:00:00" {
		t.Fatalf("iso: %+v", in.ISO)
	}
	if len(in.ISO.Boot) != 2 || in.ISO.Boot[0].Platform != "x86 BIOS" || in.ISO.Boot[1].Platform != "UEFI" {
		t.Fatalf("boot: %+v", in.ISO.Boot)
	}
	if len(in.Partitions) != 1 || !in.Partitions[0].Bootable {
		t.Fatalf("parts: %+v", in.Partitions)
	}
	var sq bool
	for _, h := range in.Hits {
		if h.Name == "SquashFS (LE)" && h.Offset == 20*2048 {
			sq = true
		}
	}
	if !sq {
		t.Fatalf("hits: %+v", in.Hits)
	}
	if len(in.HighEntropy) == 0 {
		t.Fatal("expected high-entropy region")
	}
}

func TestScanAcrossChunkBoundary(t *testing.T) {
	img := make([]byte, chunk+1000)
	copy(img[chunk-2:], "\x7fELF\x02\x01")
	hits, _, _ := Scan(bytes.NewReader(img), int64(len(img)))
	if len(hits) != 1 || hits[0].Offset != chunk-2 {
		t.Fatalf("%+v", hits)
	}
}

func TestNotISO(t *testing.T) {
	if ParseISO(bytes.NewReader(make([]byte, 100000)), 100000) != nil {
		t.Fatal("want nil")
	}
}
