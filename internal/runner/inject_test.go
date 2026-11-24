package runner

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// TestHelperProcess acts as a deterministic cross-platform child binary when
// invoked with VAULT_ZERO_HELPER_PROCESS=1 during subprocess injection tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("VAULT_ZERO_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	switch mode {
	case "echo_secret":
		fmt.Fprintf(os.Stdout, "db=%s\n", os.Getenv("DEMO_DB_DSN"))
		fmt.Fprintf(os.Stderr, "err_token=%s\n", os.Getenv("DEMO_WEBHOOK_TOKEN"))
		fmt.Fprintln(os.Stdout, "safe_status=ok")
	case "exit_code":
		os.Exit(7)
	}
	os.Exit(0)
}

func TestMergeEnvOverridesWithoutDuplication(t *testing.T) {
	base := []string{"PATH=/usr/bin", "API_URL=http://old.local", "KEEP_ME=yes"}
	merged := MergeEnv(base, map[string]string{
		"API_URL":  "http://new.local",
		"NEW_FLAG": "enabled",
	})

	found := map[string]string{}
	count := map[string]int{}
	for _, kv := range merged {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		found[k] = v
		count[k]++
	}
	if found["API_URL"] != "http://new.local" || count["API_URL"] != 1 {
		t.Fatalf("expected single overridden API_URL, got val=%q count=%d", found["API_URL"], count["API_URL"])
	}
	if found["KEEP_ME"] != "yes" || found["NEW_FLAG"] != "enabled" {
		t.Fatalf("unexpected merged env: %+v", found)
	}
}

func TestRedactingWriterAcrossSplitChunks(t *testing.T) {
	var out bytes.Buffer
	var count atomic.Int64
	secret := "example_webhook_token_01"
	rw := NewRedactingWriter(&out, []string{secret}, &count)

	payload := "prefix " + secret + " middle " + secret + " suffix"
	// Write 3 bytes at a time to force secret matches across chunk boundaries.
	for i := 0; i < len(payload); i += 3 {
		end := i + 3
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := rw.Write([]byte(payload[i:end])); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	if err := rw.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	got := out.String()
	want := "prefix " + RedactedPlaceholder + " middle " + RedactedPlaceholder + " suffix"
	if got != want {
		t.Fatalf("chunked redaction mismatch:\n got: %q\nwant: %q", got, want)
	}
	if count.Load() != 2 {
		t.Fatalf("expected 2 redactions, got %d", count.Load())
	}
}

func TestExecuteZeroDiskInjectionAndOutputRedaction(t *testing.T) {
	workDir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}

	secrets := map[string]string{
		"DEMO_DB_DSN":        "demo_database_dsn_placeholder",
		"DEMO_WEBHOOK_TOKEN": "example_webhook_token_01",
	}

	var stdout, stderr bytes.Buffer
	res, err := Execute(context.Background(), RunOptions{
		Command: []string{exe, "-test.run=TestHelperProcess"},
		Dir:     workDir,
		BaseEnv: append(os.Environ(), "VAULT_ZERO_HELPER_PROCESS=1", "HELPER_MODE=echo_secret"),
		Secrets: secrets,
		RedactOutput: true,
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", res.ExitCode)
	}
	if res.InjectedCount != 2 {
		t.Fatalf("expected 2 injected secrets, got %d", res.InjectedCount)
	}
	if res.RedactedCount != 2 {
		t.Fatalf("expected 2 redacted leaks across stdout+stderr, got %d", res.RedactedCount)
	}

	if strings.Contains(stdout.String(), "demo_database_dsn_placeholder") {
		t.Fatalf("stdout leaked secret: %q", stdout.String())
	}
	if strings.Contains(stderr.String(), "example_webhook_token_01") {
		t.Fatalf("stderr leaked secret: %q", stderr.String())
	}
	if !strings.Contains(stdout.String(), "db="+RedactedPlaceholder) || !strings.Contains(stdout.String(), "safe_status=ok") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "err_token="+RedactedPlaceholder) {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}

	// Verify ZERO files (no .env, no temp files) were written to workDir!
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 files written to disk, found %d", len(entries))
	}
}

func TestExecutePreservesChildExitCode(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}

	res, err := Execute(context.Background(), RunOptions{
		Command: []string{exe, "-test.run=TestHelperProcess"},
		BaseEnv: append(os.Environ(), "VAULT_ZERO_HELPER_PROCESS=1", "HELPER_MODE=exit_code"),
		Secrets: map[string]string{"SAMPLE_KEY": "sample_val_01"},
		Stdout:  &bytes.Buffer{},
		Stderr:  &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("Execute returned unexpected error: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("expected child exit code 7, got %d", res.ExitCode)
	}
}
