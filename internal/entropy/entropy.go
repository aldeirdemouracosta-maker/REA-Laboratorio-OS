// Package entropy computes Shannon entropy and extracts printable strings.
package entropy

import (
	"io"
	"math"
)

// Shannon returns the entropy in bits per byte (0..8) of the stream.
func Shannon(r io.Reader) (float64, error) {
	var counts [256]int64
	var total int64
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		for _, b := range buf[:n] {
			counts[b]++
		}
		total += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
	}
	if total == 0 {
		return 0, nil
	}
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h, nil
}

// Strings extracts up to max printable ASCII runs of at least minLen bytes.
// It also returns the total number of runs found.
func Strings(r io.Reader, minLen, max int) ([]string, int, error) {
	var out []string
	var cur []byte
	total := 0
	flush := func() {
		if len(cur) >= minLen {
			total++
			if len(out) < max {
				out = append(out, string(cur))
			}
		}
		cur = cur[:0]
	}
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		for _, b := range buf[:n] {
			if b >= 0x20 && b < 0x7f {
				cur = append(cur, b)
			} else {
				flush()
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, total, err
		}
	}
	flush()
	return out, total, nil
}
