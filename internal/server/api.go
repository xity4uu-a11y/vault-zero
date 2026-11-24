package server

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xity4uu-a11y/vault-zero/internal/audit"
	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
	"github.com/xity4uu-a11y/vault-zero/internal/plugins"
	"github.com/xity4uu-a11y/vault-zero/internal/vault"
)

// Config configures the local loopback JSON daemon for desktop & UI clients.
type Config struct {
	Addr             string
	VaultPath        string
	PluginsDir       string
	Version          string
	Token            string
	AutoLockDuration time.Duration
	KDFParams        crypto.KDFParams
}

// Daemon holds unlocked vault state strictly in RAM with automatic inactivity locking.
type Daemon struct {
	cfg Config

	mu           sync.Mutex
	vault        *vault.Vault
	passphrase   []byte
	lastActivity time.Time
}

// NewDaemon initializes a loopback API daemon with a generated session token if omitted.
func NewDaemon(cfg Config) (*Daemon, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:41900"
	}
	if err := validateLoopbackAddr(cfg.Addr); err != nil {
		return nil, err
	}
	if cfg.VaultPath == "" {
		cfg.VaultPath = "project.vz"
	}
	if cfg.Version == "" {
		cfg.Version = "1.0.0"
	}
	if cfg.AutoLockDuration <= 0 {
		cfg.AutoLockDuration = 5 * time.Minute
	}
	if cfg.KDFParams.Time == 0 {
		cfg.KDFParams = crypto.DefaultKDFParams()
	}
	if cfg.Token == "" {
		raw, err := crypto.RandomBytes(32)
		if err != nil {
			return nil, fmt.Errorf("generate session token: %w", err)
		}
		cfg.Token = hex.EncodeToString(raw)
	}
	return &Daemon{cfg: cfg}, nil
}

// Token returns the active session authentication token.
func (d *Daemon) Token() string {
	return d.cfg.Token
}

// Lock immediately wipes the cached passphrase in RAM and drops decrypted vault state.
func (d *Daemon) Lock() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lockLocked()
}

func (d *Daemon) lockLocked() {
	if len(d.passphrase) > 0 {
		crypto.ZeroBytes(d.passphrase)
		d.passphrase = nil
	}
	d.vault = nil
	d.lastActivity = time.Time{}
}

func (d *Daemon) checkAutoLockLocked(now time.Time) {
	if d.vault == nil {
		return
	}
	if !d.lastActivity.IsZero() && now.Sub(d.lastActivity) >= d.cfg.AutoLockDuration {
		d.lockLocked()
	}
}

// StartAutoLockLoop periodically enforces inactivity auto-locking in the background.
func (d *Daemon) StartAutoLockLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				d.Lock()
				return
			case now := <-ticker.C:
				d.mu.Lock()
				d.checkAutoLockLocked(now)
				d.mu.Unlock()
			}
		}
	}()
}

// Handler builds the HTTP router wrapped with loopback CORS and session token auth.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", d.handleHealth)
	mux.HandleFunc("/api/v1/vault/init", d.withAuth(d.handleVaultInit))
	mux.HandleFunc("/api/v1/vault/unlock", d.withAuth(d.handleVaultUnlock))
	mux.HandleFunc("/api/v1/vault/lock", d.withAuth(d.handleVaultLock))
	mux.HandleFunc("/api/v1/vault/rotate-master", d.withAuth(d.handleRotateMaster))
	mux.HandleFunc("/api/v1/secrets", d.withAuth(d.handleSecrets))
	mux.HandleFunc("/api/v1/secrets/", d.withAuth(d.handleSecretByPath))
	mux.HandleFunc("/api/v1/secrets/import-env", d.withAuth(d.handleImportEnv))
	mux.HandleFunc("/api/v1/secrets/export-template", d.withAuth(d.handleExportTemplate))
	mux.HandleFunc("/api/v1/generate", d.withAuth(d.handleGenerate))
	mux.HandleFunc("/api/v1/audit", d.withAuth(d.handleAudit))
	mux.HandleFunc("/api/v1/plugins", d.withAuth(d.handlePlugins))

	return d.withCORS(mux)
}

func validateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to bind non-loopback address %q (use 127.0.0.1)", addr)
	}
	return nil
}

func isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	if origin == "tauri://localhost" || origin == "https://tauri.localhost" || origin == "http://tauri.localhost" {
		return true
	}
	return strings.HasPrefix(origin, "http://localhost:") ||
		strings.HasPrefix(origin, "http://127.0.0.1:") ||
		origin == "http://localhost" ||
		origin == "http://127.0.0.1"
}

func (d *Daemon) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if isAllowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Vault-Token")
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Vault-Token")
		if token == "" {
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Bearer ") {
				token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			}
		}
		if len(token) == 0 || subtle.ConstantTimeCompare([]byte(token), []byte(d.cfg.Token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: invalid or missing session token"})
			return
		}
		next(w, r)
	}
}

func (d *Daemon) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	d.mu.Lock()
	now := time.Now()
	d.checkAutoLockLocked(now)
	locked := d.vault == nil
	vaultName := ""
	var remaining int
	var envs []string
	if !locked {
		vaultName = d.vault.Payload.VaultName
		envs = append([]string(nil), d.vault.Payload.Environments...)
		rem := d.cfg.AutoLockDuration - now.Sub(d.lastActivity)
		if rem > 0 {
			remaining = int(rem.Seconds())
		}
	}
	d.mu.Unlock()

	_, statErr := os.Stat(d.cfg.VaultPath)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                 "ok",
		"version":                d.cfg.Version,
		"locked":                 locked,
		"vault_path":             d.cfg.VaultPath,
		"vault_exists":           statErr == nil,
		"vault_name":             vaultName,
		"environments":           envs,
		"auto_lock_seconds":      int(d.cfg.AutoLockDuration.Seconds()),
		"auto_lock_remaining_sec": remaining,
	})
}

func (d *Daemon) handleVaultInit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Name       string `json:"name"`
		Passphrase string `json:"passphrase"`
		VaultPath  string `json:"vault_path"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Passphrase == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passphrase is required"})
		return
	}

	path := d.cfg.VaultPath
	if strings.TrimSpace(req.VaultPath) != "" {
		path = strings.TrimSpace(req.VaultPath)
	}

	pass := []byte(req.Passphrase)
	v, err := vault.Init(path, req.Name, pass, d.cfg.KDFParams)
	if err != nil {
		crypto.ZeroBytes(pass)
		status := http.StatusInternalServerError
		if errors.Is(err, vault.ErrVaultExists) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	d.mu.Lock()
	d.lockLocked()
	d.cfg.VaultPath = path
	d.vault = v
	d.passphrase = pass
	d.lastActivity = time.Now()
	d.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"status":       "initialized",
		"vault_name":   v.Payload.VaultName,
		"vault_path":   v.Path,
		"environments": v.Payload.Environments,
	})
}

func (d *Daemon) handleVaultUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Passphrase string `json:"passphrase"`
		VaultPath  string `json:"vault_path"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Passphrase == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passphrase is required"})
		return
	}

	path := d.cfg.VaultPath
	if strings.TrimSpace(req.VaultPath) != "" {
		path = strings.TrimSpace(req.VaultPath)
	}

	pass := []byte(req.Passphrase)
	v, err := vault.Load(path, pass)
	if err != nil {
		crypto.ZeroBytes(pass)
		status := http.StatusInternalServerError
		if errors.Is(err, crypto.ErrAuthenticationFailed) {
			status = http.StatusUnauthorized
		} else if os.IsNotExist(err) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	d.mu.Lock()
	d.lockLocked()
	d.cfg.VaultPath = path
	d.vault = v
	d.passphrase = pass
	d.lastActivity = time.Now()
	d.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "unlocked",
		"vault_name":   v.Payload.VaultName,
		"vault_path":   v.Path,
		"environments": v.Payload.Environments,
		"kdf_params":   v.KDFParams,
	})
}

func (d *Daemon) handleVaultLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	d.Lock()
	writeJSON(w, http.StatusOK, map[string]string{"status": "locked"})
}

func (d *Daemon) handleRotateMaster(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		CurrentPassphrase string `json:"current_passphrase"`
		NewPassphrase     string `json:"new_passphrase"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.NewPassphrase == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new_passphrase is required"})
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkAutoLockLocked(time.Now())
	if d.vault == nil {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.CurrentPassphrase), d.passphrase) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current passphrase mismatch"})
		return
	}

	newPass := []byte(req.NewPassphrase)
	if err := d.vault.RotateMaster(newPass, d.cfg.KDFParams); err != nil {
		crypto.ZeroBytes(newPass)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	crypto.ZeroBytes(d.passphrase)
	d.passphrase = newPass
	d.lastActivity = time.Now()
	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}

func (d *Daemon) handleSecrets(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkAutoLockLocked(time.Now())
	if d.vault == nil {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked"})
		return
	}
	d.lastActivity = time.Now()

	switch r.Method {
	case http.MethodGet:
		env := r.URL.Query().Get("env")
		entries := d.vault.List(env)
		if r.URL.Query().Get("masked") == "true" {
			for _, e := range entries {
				e.Value = "********"
				e.History = nil
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"vault_name":   d.vault.Payload.VaultName,
			"environments": d.vault.Payload.Environments,
			"secrets":      entries,
		})

	case http.MethodPost:
		var req struct {
			Env   string   `json:"env"`
			Key   string   `json:"key"`
			Value string   `json:"value"`
			Note  string   `json:"note"`
			Tags  []string `json:"tags"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if req.Env == "" {
			req.Env = "dev"
		}
		entry, err := d.vault.Set(req.Env, req.Key, req.Value, req.Note, req.Tags)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := d.vault.Save(d.passphrase); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, entry)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (d *Daemon) handleSecretByPath(w http.ResponseWriter, r *http.Request) {
	// Routes /api/v1/secrets/{env}/{key}
	sub := strings.TrimPrefix(r.URL.Path, "/api/v1/secrets/")
	if sub == "import-env" {
		d.handleImportEnv(w, r)
		return
	}
	if sub == "export-template" {
		d.handleExportTemplate(w, r)
		return
	}

	parts := strings.Split(sub, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected /api/v1/secrets/{env}/{key}"})
		return
	}
	env, key := parts[0], parts[1]

	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkAutoLockLocked(time.Now())
	if d.vault == nil {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked"})
		return
	}
	d.lastActivity = time.Now()

	switch r.Method {
	case http.MethodGet:
		entry, err := d.vault.Get(env, key)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, vault.ErrSecretNotFound) {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, entry)

	case http.MethodDelete:
		if err := d.vault.Delete(env, key); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, vault.ErrSecretNotFound) {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		if err := d.vault.Save(d.passphrase); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "env": env, "key": key})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (d *Daemon) handleImportEnv(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Env       string `json:"env"`
		Content   string `json:"content"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Env == "" {
		req.Env = "dev"
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkAutoLockLocked(time.Now())
	if d.vault == nil {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked"})
		return
	}
	d.lastActivity = time.Now()

	report, err := d.vault.ImportEnvReader(req.Env, strings.NewReader(req.Content), req.Overwrite)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := d.vault.Save(d.passphrase); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (d *Daemon) handleExportTemplate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	env := r.URL.Query().Get("env")
	if env == "" {
		env = "dev"
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkAutoLockLocked(time.Now())
	if d.vault == nil {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked"})
		return
	}
	d.lastActivity = time.Now()

	writeJSON(w, http.StatusOK, map[string]string{
		"env":      env,
		"template": d.vault.ExportTemplate(env),
	})
}

func (d *Daemon) handleGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var opts crypto.GenerateOptions
	if err := decodeJSONBody(r, &opts); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	generated, err := crypto.GenerateSecret(opts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, generated)
}

func (d *Daemon) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkAutoLockLocked(time.Now())
	if d.vault == nil {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked"})
		return
	}
	d.lastActivity = time.Now()

	report := audit.Scan(d.vault, time.Now().UTC())
	writeJSON(w, http.StatusOK, report)
}

func (d *Daemon) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	dir := d.cfg.PluginsDir
	if dir == "" {
		dir = "plugins"
	}
	manifests, results, err := plugins.LoadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"plugins": []plugins.Manifest{},
			"results": []plugins.ValidationResult{},
			"warning": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"plugins": manifests,
		"results": results,
	})
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2*1024*1024))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
