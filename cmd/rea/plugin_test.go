package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPluginAssetsAreValid(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, f := range []string{".mcp.json", ".claude-plugin/marketplace.json",
		"plugin/rea-lab/.mcp.json", "plugin/rea-lab/.claude-plugin/plugin.json"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(root, "plugin/rea-lab/*/*.md"))
	files2, _ := filepath.Glob(filepath.Join(root, "plugin/rea-lab/skills/*/SKILL.md"))
	files = append(files, files2...)
	if len(files) < 11 {
		t.Fatalf("expected agents, commands and skills, got %d", len(files))
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		s := string(b)
		if !strings.HasPrefix(s, "---\n") || strings.Count(s, "\n---\n") < 1 || !strings.Contains(s, "description:") {
			t.Fatalf("%s: bad frontmatter", f)
		}
	}
}
