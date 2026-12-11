// Package ghidra drives Ghidra's headless analyzer to decompile/inspect a
// sample. The sample is imported read-only into a throw-away project, so the
// original file is never modified.
package ghidra

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

//go:embed ExportREA.java
var exportScript []byte

// Function is one function discovered by Ghidra.
type Function struct {
	Name  string `json:"name"`
	Entry string `json:"entry"`
	Size  int    `json:"size"`
	Thunk bool   `json:"thunk"`
}

// GString is a defined string in the program.
type GString struct {
	Addr  string `json:"addr"`
	Value string `json:"value"`
}

// Result is what ExportREA.java emits.
type Result struct {
	Program       string     `json:"program"`
	Language      string     `json:"language"`
	Compiler      string     `json:"compiler"`
	Format        string     `json:"format"`
	ImageBase     string     `json:"image_base"`
	FunctionCount int        `json:"function_count"`
	Functions     []Function `json:"functions"`
	Imports       []string   `json:"imports"`
	Strings       []GString  `json:"strings"`
}

// Runner executes a command; replaceable in tests.
type Runner func(ctx context.Context, dir, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	return cmd.CombinedOutput()
}

// Client runs headless Ghidra.
type Client struct {
	Home    string        // GHIDRA_HOME / install dir
	Timeout time.Duration // per analysis
	Run     Runner
}

// ErrNotInstalled is returned when no Ghidra installation is found.
var ErrNotInstalled = errors.New("Ghidra not found: set GHIDRA_HOME to the install directory (the one containing support/analyzeHeadless)")

// New locates Ghidra from GHIDRA_HOME or common install paths.
func New() (*Client, error) {
	cands := []string{os.Getenv("GHIDRA_HOME"), "/opt/ghidra", "/usr/share/ghidra", "/usr/local/ghidra"}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if _, err := os.Stat(headless(c)); err == nil {
			return &Client{Home: c, Timeout: 15 * time.Minute, Run: execRunner}, nil
		}
	}
	return nil, ErrNotInstalled
}

func headless(home string) string {
	n := "analyzeHeadless"
	if runtime.GOOS == "windows" {
		n += ".bat"
	}
	return filepath.Join(home, "support", n)
}

// Args builds the analyzeHeadless command line (exported for testing and
// for showing users exactly what will run).
func Args(projDir, sample, scriptDir, outJSON string) []string {
	return []string{
		projDir, "rea_project",
		"-import", sample,
		"-readOnly", "-deleteProject", "-noanalysis=false",
		"-scriptPath", scriptDir,
		"-postScript", "ExportREA.java", outJSON,
	}
}

// Analyze imports sample into a temporary project and returns the export.
func (c *Client) Analyze(ctx context.Context, sample string) (*Result, string, error) {
	if _, err := os.Stat(sample); err != nil {
		return nil, "", err
	}
	work, err := os.MkdirTemp("", "rea-ghidra-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(work)
	scriptDir := filepath.Join(work, "scripts")
	projDir := filepath.Join(work, "proj")
	for _, d := range []string{scriptDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, "", err
		}
	}
	if err := os.WriteFile(filepath.Join(scriptDir, "ExportREA.java"), exportScript, 0o600); err != nil {
		return nil, "", err
	}
	out := filepath.Join(work, "export.json")
	abs, err := filepath.Abs(sample)
	if err != nil {
		return nil, "", err
	}
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	log, err := c.Run(ctx, work, headless(c.Home), Args(projDir, abs, scriptDir, out)...)
	if err != nil {
		return nil, string(log), fmt.Errorf("analyzeHeadless: %w", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return nil, string(log), fmt.Errorf("Ghidra produced no export (script failed?): %w", err)
	}
	var res Result
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, string(log), fmt.Errorf("bad export JSON: %w", err)
	}
	return &res, string(log), nil
}
