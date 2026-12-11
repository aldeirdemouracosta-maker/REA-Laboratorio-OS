package filetype

import (
	"bytes"
	"testing"
)

func TestFlashDumpIsNotText(t *testing.T) {
	b := bytes.Repeat([]byte{0xff}, 8192)
	if i := Detect(bytes.NewReader(b), int64(len(b))); i.Kind != "unknown" {
		t.Fatalf("%+v", i)
	}
}

func TestTextAndUTF8(t *testing.T) {
	b := []byte("olá, mundo — texto\n")
	if i := Detect(bytes.NewReader(b), int64(len(b))); i.Kind != "document" {
		t.Fatalf("%+v", i)
	}
}
