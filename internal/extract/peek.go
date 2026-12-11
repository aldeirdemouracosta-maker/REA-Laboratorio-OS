package extract

import (
	"bufio"
	"io"
)

func bufioPeek(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, 4096) }
