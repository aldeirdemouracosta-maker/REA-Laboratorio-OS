package firmware

import "io"

// Info is the firmware/disc analysis of one image.
type Info struct {
	Hits          []Hit       `json:"signatures"`
	HitsTruncated bool        `json:"signatures_truncated,omitempty"`
	HighEntropy   []Region    `json:"high_entropy_regions,omitempty"`
	ISO           *ISO        `json:"iso,omitempty"`
	Partitions    []Partition `json:"partitions,omitempty"`
}

// Analyze runs all firmware checks on r.
func Analyze(r io.ReaderAt, size int64) (*Info, error) {
	in := &Info{}
	var err error
	if in.Hits, in.HitsTruncated, err = Scan(r, size); err != nil {
		return nil, err
	}
	if in.HighEntropy, err = EntropyRegions(r, size); err != nil {
		return nil, err
	}
	in.ISO = ParseISO(r, size)
	in.Partitions = ParsePartitions(r, size)
	return in, nil
}
