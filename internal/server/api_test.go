package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
)

func TestDaemonLoopbackLifecycleAndSecurity(t *testing.T) {
	// Reject non-loopback bind addresses.
	if _, err := NewDaemon(Config{Addr: "0.0.0.0:41900"}); err == nil {
		t.Fatal("expected error when binding non-loopback address 0.0.0.0")
	}

	vaultPath := filepath.Join(t.TempDir(), "daemon.vz")
	d, err := NewDaemon(Config{
		Addr:             "127.0.0.1:41901",
		VaultPath:        vaultPath,
		PluginsDir:       filepath.Join("..", "..", "plugins"),
		AutoLockDuration: 2 * time.Minute,
		KDFParams:        crypto.FastTestKDFParams(),
	})
	if err != nil {
		t.Fatalf("NewDaemon failed: %v", err)
	}
	ts := httptest.NewServer(d.Handler())
	defer ts.Close()

	client := ts.Client()
	doReq := func(method, path string, body any, withToken bool) *http.Response {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if withToken {
			req.Header.Set("X-Vault-Token", d.Token())
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTP %s %s failed: %v", method, path, err)
		}
		return resp
	}

	// 1. Unauthorized requests are rejected.
	resp := doReq(http.MethodGet, "/api/v1/secrets", nil, false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Init vault.
	resp = doReq(http.MethodPost, "/api/v1/vault/init", map[string]string{
		"name":       "api-demo",
		"passphrase": "daemon-test-passphrase",
	}, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on init, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. Create secret.
	resp = doReq(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env":   "dev",
		"key":   "DATABASE_URL",
		"value": "demo_database_dsn_placeholder_secure_01",
		"note":  "local db",
		"tags":  []string{"db"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on secret set, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4. Export key-only template (must not leak value).
	resp = doReq(http.MethodGet, "/api/v1/secrets/export-template?env=dev", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on export-template, got %d", resp.StatusCode)
	}
	var tmplResp struct {
		Template string `json:"template"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tmplResp)
	resp.Body.Close()
	if !strings.Contains(tmplResp.Template, "DATABASE_URL=") || strings.Contains(tmplResp.Template, "demo_database_dsn") {
		t.Fatalf("unexpected export template: %q", tmplResp.Template)
	}

	// 5. Audit endpoint works.
	resp = doReq(http.MethodGet, "/api/v1/audit", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on audit, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. Plugins endpoint loads 5 manifests.
	resp = doReq(http.MethodGet, "/api/v1/plugins", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on plugins, got %d", resp.StatusCode)
	}
	var pResp struct {
		Plugins []any `json:"plugins"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pResp)
	resp.Body.Close()
	if len(pResp.Plugins) != 5 {
		t.Fatalf("expected 5 plugins from API, got %d", len(pResp.Plugins))
	}

	// 7. Lock vault and verify 423 Locked.
	resp = doReq(http.MethodPost, "/api/v1/vault/lock", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on lock, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = doReq(http.MethodGet, "/api/v1/secrets", nil, true)
	if resp.StatusCode != http.StatusLocked {
		t.Fatalf("expected 423 Locked after lock, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}
