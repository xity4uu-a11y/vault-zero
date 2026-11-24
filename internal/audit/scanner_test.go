package audit

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
	"github.com/xity4uu-a11y/vault-zero/internal/vault"
)

func TestScanHealthyVaultScores100(t *testing.T) {
	v, err := vault.Init(filepath.Join(t.TempDir(), "healthy.vz"), "healthy", []byte("audit-pass"), crypto.FastTestKDFParams())
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	g1, _ := crypto.GenerateSecret(crypto.GenerateOptions{Mode: crypto.ModeRandom, Length: 32})
	g2, _ := crypto.GenerateSecret(crypto.GenerateOptions{Mode: crypto.ModeHex, Length: 32})
	_, _ = v.Set("dev", "SESSION_SIGNING_KEY", g1.Value, "dev signing key", []string{"auth"})
	_, _ = v.Set("prod", "SESSION_SIGNING_KEY", g2.Value, "prod signing key", []string{"auth"})

	report := Scan(v, time.Now().UTC())
	if report.Score != 100 || report.Grade != "A" {
		t.Fatalf("expected 100/A for healthy vault, got %d/%s (findings=%+v)", report.Score, report.Grade, report.Findings)
	}
	if report.Metrics.HealthySecrets != 2 {
		t.Fatalf("expected 2 healthy secrets, got %d", report.Metrics.HealthySecrets)
	}
}

func TestScanDetectsWeakDuplicateAndOverdueRotation(t *testing.T) {
	v, err := vault.Init(filepath.Join(t.TempDir(), "issues.vz"), "issues", []byte("audit-pass"), crypto.FastTestKDFParams())
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Weak entropy / dictionary value
	_, _ = v.Set("dev", "WEAK_PASS", "password123", "", nil)

	// Cross-env duplicate touching prod (critical)
	sharedVal := "SharedCrossEnvTokenExample_9876543210!"
	_, _ = v.Set("dev", "WEBHOOK_TOKEN", sharedVal, "", nil)
	_, _ = v.Set("prod", "WEBHOOK_TOKEN", sharedVal, "", nil)

	// Overdue rotation (> 90 days old)
	strongVal, _ := crypto.GenerateSecret(crypto.GenerateOptions{Mode: crypto.ModeRandom, Length: 32})
	_, _ = v.Set("prod", "LEGACY_SIGNING_KEY", strongVal.Value, "", nil)
	v.Payload.Secrets["prod"]["LEGACY_SIGNING_KEY"].RotatedAt = time.Now().UTC().AddDate(0, 0, -120)

	report := Scan(v, time.Now().UTC())
	if report.Score >= 60 {
		t.Fatalf("expected low security score < 60, got %d (%s)", report.Score, report.Grade)
	}

	rules := map[string]bool{}
	for _, f := range report.Findings {
		rules[f.Rule] = true
	}
	for _, want := range []string{"WEAK_ENTROPY", "DUPLICATE_CROSS_ENV", "ROTATION_OVERDUE"} {
		if !rules[want] {
			t.Fatalf("expected finding rule %s, got findings: %+v", want, report.Findings)
		}
	}
}
