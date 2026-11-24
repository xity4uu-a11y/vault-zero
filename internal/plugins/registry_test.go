package plugins

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRepoPluginsAllPass(t *testing.T) {
	dir := filepath.Join("..", "..", "plugins")
	manifests, results, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir(%s) failed: %v", dir, err)
	}
	if len(results) != 5 {
		t.Fatalf("expected 5 plugin manifests, got %d", len(results))
	}
	for _, r := range results {
		if !r.Valid {
			t.Fatalf("plugin %s failed validation: %v", r.File, r.Errors)
		}
	}
	if len(manifests) != 5 {
		t.Fatalf("expected 5 valid manifests, got %d", len(manifests))
	}
}

func TestValidateRejectsUnknownPermissionAndBadSemver(t *testing.T) {
	dir := t.TempDir()
	badJSON := `{
  "id": "bad-plugin",
  "name": "Bad Plugin",
  "version": "v1",
  "description": "Invalid manifest testing strict validation checks.",
  "category": "runtime",
  "author": "tester",
  "command": "vault-zero",
  "args_template": ["run"],
  "hooks": ["pre-run"],
  "permissions": ["root-shell-exec"]
}`
	if err := os.WriteFile(filepath.Join(dir, "bad-plugin.json"), []byte(badJSON), 0o600); err != nil {
		t.Fatalf("write bad manifest: %v", err)
	}

	manifests, results, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir unexpected error: %v", err)
	}
	if len(manifests) != 0 {
		t.Fatalf("expected 0 valid manifests, got %d", len(manifests))
	}
	if len(results) != 1 || results[0].Valid {
		t.Fatalf("expected 1 invalid result, got %+v", results)
	}
	if len(results[0].Errors) < 2 {
		t.Fatalf("expected at least 2 validation errors, got %v", results[0].Errors)
	}
}
