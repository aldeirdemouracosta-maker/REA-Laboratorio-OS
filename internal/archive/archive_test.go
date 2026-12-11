package archive

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func mkzip(t *testing.T, files map[string][]byte) *bytes.Reader {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for n, d := range files {
		f, _ := w.Create(n)
		f.Write(d)
	}
	w.Close()
	return bytes.NewReader(buf.Bytes())
}

// minimal UTF-16 AXML with a string pool only
func axml(strs ...string) []byte {
	var pool bytes.Buffer
	offs := []uint32{}
	for _, s := range strs {
		offs = append(offs, uint32(pool.Len()))
		u := utf16.Encode([]rune(s))
		binary.Write(&pool, binary.LittleEndian, uint16(len(u)))
		binary.Write(&pool, binary.LittleEndian, u)
		binary.Write(&pool, binary.LittleEndian, uint16(0))
	}
	for pool.Len()%4 != 0 {
		pool.WriteByte(0)
	}
	hdr := 28
	strStart := hdr + 4*len(strs)
	var sp bytes.Buffer
	le := binary.LittleEndian
	binary.Write(&sp, le, uint16(1))
	binary.Write(&sp, le, uint16(28))
	binary.Write(&sp, le, uint32(strStart+pool.Len()))
	binary.Write(&sp, le, uint32(len(strs)))
	binary.Write(&sp, le, uint32(0))
	binary.Write(&sp, le, uint32(0))
	binary.Write(&sp, le, uint32(strStart))
	binary.Write(&sp, le, uint32(0))
	binary.Write(&sp, le, offs)
	sp.Write(pool.Bytes())
	var out bytes.Buffer
	binary.Write(&out, le, uint16(3))
	binary.Write(&out, le, uint16(8))
	binary.Write(&out, le, uint32(8+sp.Len()))
	out.Write(sp.Bytes())
	return out.Bytes()
}

func TestAPKDetection(t *testing.T) {
	r := mkzip(t, map[string][]byte{
		"AndroidManifest.xml":   axml("package", "com.example.app", "android.permission.READ_SMS", "android.permission.INTERNET"),
		"classes.dex":           []byte("dex\n035"),
		"lib/arm64-v8a/libx.so": []byte("x"),
		"META-INF/CERT.RSA":     []byte("sig"),
	})
	in, err := Parse(r, r.Size())
	if err != nil || in == nil {
		t.Fatal(err, in)
	}
	if in.Flavor != "apk" || in.APK == nil {
		t.Fatalf("flavor %s", in.Flavor)
	}
	if len(in.APK.Permissions) != 2 || in.APK.Package != "com.example.app" {
		t.Fatalf("%+v", in.APK)
	}
	if len(in.APK.NativeABIs) != 1 || in.APK.NativeABIs[0] != "arm64-v8a" {
		t.Fatalf("abi %+v", in.APK)
	}
}

func TestZipSlipAndBomb(t *testing.T) {
	r := mkzip(t, map[string][]byte{
		"../evil.txt": []byte("x"),
		"zeros.bin":   make([]byte, 5<<20),
	})
	in, _ := Parse(r, r.Size())
	if len(in.Warnings) < 2 {
		t.Fatalf("warnings: %v", in.Warnings)
	}
}

func TestNotZip(t *testing.T) {
	r := bytes.NewReader([]byte("nope"))
	if in, err := Parse(r, r.Size()); in != nil || err != nil {
		t.Fatal("want nil")
	}
}
