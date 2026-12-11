package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The package pre-check must fail on missing required packages and prune
// missing optional ones, without needing network or apt.
func TestCheckPackagesScript(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config", "package-lists")
	os.MkdirAll(cfg, 0o755)
	os.WriteFile(filepath.Join(cfg, "a-core.list.chroot"), []byte("# c\ngood\n\nbad-required\n"), 0o644)
	os.WriteFile(filepath.Join(cfg, "b-optional.list.chroot"), []byte("good2 # ok\nbad-optional\n"), 0o644)
	stub := filepath.Join(dir, "apt-cache")
	os.WriteFile(stub, []byte("#!/bin/sh\nfor a; do last=$a; done\ncase \"$last\" in bad-*) exit 100;; esac\nexit 0\n"), 0o755)

	script, _ := filepath.Abs("../../iso/check-packages.sh")
	cmd := exec.Command("bash", script, "trixie", filepath.Join(dir, "config"))
	cmd.Env = append(os.Environ(), "APT_CACHE_CMD="+stub, "SKIP_UPDATE=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("must fail on a missing required package:\n%s", out)
	}
	if !strings.Contains(string(out), "bad-required") || !strings.Contains(string(out), "opcional 'bad-optional'") {
		t.Fatalf("messages: %s", out)
	}
	opt, _ := os.ReadFile(filepath.Join(cfg, "b-optional.list.chroot"))
	if strings.Contains(string(opt), "bad-optional") || !strings.Contains(string(opt), "good2") {
		t.Fatalf("optional list not pruned correctly: %q", opt)
	}
	core, _ := os.ReadFile(filepath.Join(cfg, "a-core.list.chroot"))
	if !strings.Contains(string(core), "bad-required") {
		t.Fatal("required list must be left intact")
	}
}

// rea-persist must be syntactically valid, refuse non-root, and keep its
// safety guards (live medium only, removable disk, explicit confirmation).
func TestReaPersistGuards(t *testing.T) {
	script, _ := filepath.Abs("../../iso/config/includes.chroot/usr/local/sbin/rea-persist")
	if out, err := exec.Command("bash", "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("syntax: %s", out)
	}
	b, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/run/live/medium", "TRAN", "SIM", "mkpart", "/home/user union"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing guard %q", want)
		}
	}
	for _, bad := range []string{"mklabel", "wipefs", "dd if="} {
		if strings.Contains(string(b), bad) {
			t.Errorf("destructive command %q must not appear", bad)
		}
	}
	if os.Geteuid() != 0 {
		out, err := exec.Command("bash", script).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "sudo") {
			t.Fatalf("must refuse non-root: %v %s", err, out)
		}
	}
}
