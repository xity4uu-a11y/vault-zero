package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
)

func TestVaultInitSetGetDeleteAndPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "project.vz")
	pass := []byte("vault-store-test-passphrase")

	v, err := Init(vaultPath, "demo-service", pass, crypto.FastTestKDFParams())
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Re-init on existing path must fail.
	if _, err := Init(vaultPath, "dup", pass, crypto.FastTestKDFParams()); !errors.Is(err, ErrVaultExists) {
		t.Fatalf("expected ErrVaultExists, got %v", err)
	}

	e1, err := v.Set("dev", "DATABASE_URL", "demo_postgres_dsn_local_placeholder", "local database", []string{"db", "core"})
	if err != nil {
		t.Fatalf("Set dev DATABASE_URL failed: %v", err)
	}
	if e1.Version != 1 {
		t.Fatalf("expected version 1, got %d", e1.Version)
	}

	// Update same key and verify version history increments.
	e2, err := v.Set("dev", "DATABASE_URL", "demo_postgres_dsn_rotated_placeholder", "rotated dsn", []string{"db", "rotated"})
	if err != nil {
		t.Fatalf("Update dev DATABASE_URL failed: %v", err)
	}
	if e2.Version != 2 || len(e2.History) != 1 {
		t.Fatalf("expected version 2 with 1 history record, got v=%d hist=%d", e2.Version, len(e2.History))
	}
	if e2.History[0].Value != "demo_postgres_dsn_local_placeholder" {
		t.Fatalf("unexpected history value: %q", e2.History[0].Value)
	}

	// Isolate staging & prod environments.
	if _, err := v.Set("prod", "DATABASE_URL", "demo_postgres_dsn_prod_placeholder", "production db", []string{"db"}); err != nil {
		t.Fatalf("Set prod DATABASE_URL failed: %v", err)
	}

	if err := v.Save(pass); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Verify disk file does not contain plaintext secret values!
	rawBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if strings.Contains(string(rawBytes), "demo_postgres_dsn") {
		t.Fatal("encrypted .vz file leaked plaintext secret on disk!")
	}

	// Reload from disk and verify data integrity.
	loaded, err := Load(vaultPath, pass)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	gotDev, err := loaded.Get("dev", "DATABASE_URL")
	if err != nil {
		t.Fatalf("Get dev failed: %v", err)
	}
	if gotDev.Value != "demo_postgres_dsn_rotated_placeholder" || gotDev.Version != 2 {
		t.Fatalf("loaded dev entry mismatch: %+v", gotDev)
	}
	gotProd, err := loaded.Get("prod", "DATABASE_URL")
	if err != nil {
		t.Fatalf("Get prod failed: %v", err)
	}
	if gotProd.Value != "demo_postgres_dsn_prod_placeholder" {
		t.Fatalf("loaded prod entry mismatch: %+v", gotProd)
	}

	// Delete key and verify ErrSecretNotFound.
	if err := loaded.Delete("dev", "DATABASE_URL"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := loaded.Get("dev", "DATABASE_URL"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound after delete, got %v", err)
	}
}

func TestVaultRotateMasterPassphrase(t *testing.T) {
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "rotate.vz")
	oldPass := []byte("old-master-passphrase")
	newPass := []byte("new-master-passphrase-2026")

	v, err := Init(vaultPath, "rotate-demo", oldPass, crypto.FastTestKDFParams())
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if _, err := v.Set("prod", "WEBHOOK_SECRET", "example_webhook_token_01", "webhook", nil); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if err := v.Save(oldPass); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	if err := v.RotateMaster(newPass, crypto.FastTestKDFParams()); err != nil {
		t.Fatalf("RotateMaster failed: %v", err)
	}

	// Old passphrase must be rejected.
	if _, err := Load(vaultPath, oldPass); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed with old passphrase, got %v", err)
	}

	// New passphrase unlocks intact secrets.
	reloaded, err := Load(vaultPath, newPass)
	if err != nil {
		t.Fatalf("Load with new passphrase failed: %v", err)
	}
	got, err := reloaded.Get("prod", "WEBHOOK_SECRET")
	if err != nil {
		t.Fatalf("Get after rotation failed: %v", err)
	}
	if got.Value != "example_webhook_token_01" {
		t.Fatalf("value mismatch after rotation: %q", got.Value)
	}
}

func TestImportEnvAndExportTemplateZeroLeak(t *testing.T) {
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "dotenv.vz")
	pass := []byte("dotenv-test-pass")

	v, err := Init(vaultPath, "dotenv-demo", pass, crypto.FastTestKDFParams())
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	dotenvContent := `
# Application config
DATABASE_URL="postgres://demo_user:demo_pass@localhost:5432/app?sslmode=disable"
export REDIS_URL=redis://localhost:6379/0 # inline comment
SIGNING_TOKEN='single_quoted_value_with_#_and_=_chars'
MULTILINE_NOTE="line1\nline2"
`

	report, err := v.ImportEnvReader("dev", strings.NewReader(dotenvContent), false)
	if err != nil {
		t.Fatalf("ImportEnvReader failed: %v", err)
	}
	if report.Imported != 4 || report.Skipped != 0 {
		t.Fatalf("unexpected import report: %+v", report)
	}

	// Verify parsed values
	gotRedis, _ := v.Get("dev", "REDIS_URL")
	if gotRedis.Value != "redis://localhost:6379/0" {
		t.Fatalf("unexpected REDIS_URL: %q", gotRedis.Value)
	}
	gotSigning, _ := v.Get("dev", "SIGNING_TOKEN")
	if gotSigning.Value != "single_quoted_value_with_#_and_=_chars" {
		t.Fatalf("unexpected SIGNING_TOKEN: %q", gotSigning.Value)
	}
	gotMulti, _ := v.Get("dev", "MULTILINE_NOTE")
	if gotMulti.Value != "line1\nline2" {
		t.Fatalf("unexpected MULTILINE_NOTE: %q", gotMulti.Value)
	}

	// Second import without overwrite should skip all 4.
	report2, err := v.ImportEnvReader("dev", strings.NewReader(dotenvContent), false)
	if err != nil {
		t.Fatalf("second ImportEnvReader failed: %v", err)
	}
	if report2.Skipped != 4 || report2.Updated != 0 {
		t.Fatalf("expected 4 skipped, got %+v", report2)
	}

	// Export template must include keys and NEVER include any secret values.
	tmpl := v.ExportTemplate("dev")
	for _, key := range []string{"DATABASE_URL=", "REDIS_URL=", "SIGNING_TOKEN=", "MULTILINE_NOTE="} {
		if !strings.Contains(tmpl, key) {
			t.Fatalf("expected template to contain %q, got:\n%s", key, tmpl)
		}
	}
	for _, secretVal := range []string{"demo_pass", "localhost:6379", "single_quoted_value", "line1"} {
		if strings.Contains(tmpl, secretVal) {
			t.Fatalf("template leaked secret fragment %q:\n%s", secretVal, tmpl)
		}
	}
}
