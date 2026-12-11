// Package report defines the analysis report and its renderers.
package report

import (
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/archive"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/binfmt"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/filetype"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/firmware"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/hashing"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/rules"
)

type FileInfo struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"mod_time"`
}

type Finding struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type Report struct {
	Tool              string          `json:"tool"`
	Version           string          `json:"version"`
	GeneratedAt       string          `json:"generated_at"`
	File              FileInfo        `json:"file"`
	Hashes            hashing.Digests `json:"hashes"`
	Type              filetype.Info   `json:"type"`
	Entropy           float64         `json:"entropy"`
	Binary            *binfmt.Info    `json:"binary,omitempty"`
	Archive           *archive.Info   `json:"archive,omitempty"`
	Firmware          *firmware.Info  `json:"firmware,omitempty"`
	Rules             []rules.Match   `json:"rules,omitempty"`
	Findings          []Finding       `json:"findings"`
	Strings           []string        `json:"strings,omitempty"`
	StringsTotal      int             `json:"strings_total"`
	ReadOnly          bool            `json:"read_only"`
	IntegrityVerified bool            `json:"integrity_verified"`
}
