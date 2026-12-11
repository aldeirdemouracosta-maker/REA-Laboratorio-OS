package binfmt

import (
	"os"
	"strings"
	"testing"
)

func TestParseSelfELF(t *testing.T) {
	f, err := os.Open(os.Args[0]) // the test binary itself is a native executable
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in, err := Parse(f)
	if err != nil || in == nil {
		t.Fatalf("parse: %v %v", in, err)
	}
	if in.Format == "" || len(in.Sections) == 0 || in.Entry == 0 {
		t.Fatalf("incomplete: %+v", in)
	}
}

func TestParseNonBinary(t *testing.T) {
	in, err := Parse(strings.NewReader("just text"))
	if in != nil || err != nil {
		t.Fatalf("want nil,nil got %v %v", in, err)
	}
}
