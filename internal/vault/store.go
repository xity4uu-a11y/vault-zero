package vault

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
)

const (
	SchemaVersion     = 1
	MaxVersionHistory = 25
)

var (
	DefaultEnvironments = []string{"dev", "staging", "prod"}

	envNameRegex   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	secretKeyRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

	ErrVaultExists    = errors.New("vault file already exists")
	ErrSecretNotFound = errors.New("secret not found")
	ErrInvalidEnv     = errors.New("invalid environment name")
	ErrInvalidKey     = errors.New("invalid secret key name")
)

// SecretVersion stores a historical revision of a secret value.
type SecretVersion struct {
	Version   int       `json:"version"`
	Value     string    `json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
	Note      string    `json:"note,omitempty"`
}

// SecretEntry stores a single environment-scoped secret with rotation metadata and history.
type SecretEntry struct {
	Key       string          `json:"key"`
	Value     string          `json:"value"`
	Env       string          `json:"env"`
	Tags      []string        `json:"tags,omitempty"`
	Note      string          `json:"note,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	RotatedAt time.Time       `json:"rotated_at"`
	Version   int             `json:"version"`
	History   []SecretVersion `json:"history,omitempty"`
}

// VaultPayload is the plaintext JSON structure encrypted inside a .vz envelope.
type VaultPayload struct {
	SchemaVersion int                                `json:"schema_version"`
	VaultName     string                             `json:"vault_name"`
	CreatedAt     time.Time                          `json:"created_at"`
	UpdatedAt     time.Time                          `json:"updated_at"`
	Environments  []string                           `json:"environments"`
	Secrets       map[string]map[string]*SecretEntry `json:"secrets"`
}

// Vault represents an opened, in-memory decrypted vault bound to a .vz file on disk.
type Vault struct {
	Path      string
	KDFParams crypto.KDFParams
	Payload   *VaultPayload
}

// ImportReport summarizes results of a .env import operation.
type ImportReport struct {
	Env      string   `json:"env"`
	Imported int      `json:"imported"`
	Updated  int      `json:"updated"`
	Skipped  int      `json:"skipped"`
	Keys     []string `json:"keys"`
}

// ValidateEnvName checks that an environment identifier is safe and canonical.
func ValidateEnvName(env string) error {
	if !envNameRegex.MatchString(env) {
		return fmt.Errorf("%w: %q (must match ^[a-z][a-z0-9_-]{0,31}$)", ErrInvalidEnv, env)
	}
	return nil
}

// ValidateSecretKey checks that a secret key is a valid environment variable / identifier.
func ValidateSecretKey(key string) error {
	if !secretKeyRegex.MatchString(key) {
		return fmt.Errorf("%w: %q (must match ^[A-Za-z_][A-Za-z0-9_.-]{0,127}$)", ErrInvalidKey, key)
	}
	return nil
}

// Init creates a brand-new encrypted .vz vault file on disk.
func Init(path, name string, passphrase []byte, params crypto.KDFParams) (*Vault, error) {
	if path == "" {
		return nil, errors.New("vault path must not be empty")
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrVaultExists, path)
	}
	if name == "" {
		base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		if base == "" {
			base = "default"
		}
		name = base
	}
	now := time.Now().UTC()
	envs := append([]string(nil), DefaultEnvironments...)
	secrets := make(map[string]map[string]*SecretEntry, len(envs))
	for _, env := range envs {
		secrets[env] = make(map[string]*SecretEntry)
	}

	v := &Vault{
		Path:      path,
		KDFParams: params,
		Payload: &VaultPayload{
			SchemaVersion: SchemaVersion,
			VaultName:     name,
			CreatedAt:     now,
			UpdatedAt:     now,
			Environments:  envs,
			Secrets:       secrets,
		},
	}
	if err := v.Save(passphrase); err != nil {
		return nil, err
	}
	return v, nil
}

// Load reads, verifies AAD & GCM authentication, and decrypts a .vz vault file into RAM.
func Load(path string, passphrase []byte) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read vault file: %w", err)
	}

	var env crypto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: invalid json: %v", crypto.ErrInvalidEnvelope, err)
	}

	plaintext, err := crypto.Open(&env, passphrase)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(plaintext)

	var payload VaultPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("corrupt vault payload: %w", err)
	}
	if payload.Secrets == nil {
		payload.Secrets = make(map[string]map[string]*SecretEntry)
	}
	for _, e := range payload.Environments {
		if payload.Secrets[e] == nil {
			payload.Secrets[e] = make(map[string]*SecretEntry)
		}
	}

	return &Vault{
		Path:      path,
		KDFParams: env.KDFParams,
		Payload:   &payload,
	}, nil
}

// Save encrypts the in-memory vault payload and writes it atomically (temp + 0600 + fsync + rename).
func (v *Vault) Save(passphrase []byte) error {
	if v == nil || v.Payload == nil {
		return errors.New("vault is not initialized")
	}
	v.Payload.UpdatedAt = time.Now().UTC()

	plaintext, err := json.Marshal(v.Payload)
	if err != nil {
		return fmt.Errorf("marshal vault payload: %w", err)
	}
	defer crypto.ZeroBytes(plaintext)

	envelope, err := crypto.Seal(plaintext, passphrase, v.KDFParams)
	if err != nil {
		return err
	}

	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal vault envelope: %w", err)
	}
	encoded = append(encoded, '\n')

	return atomicWriteFile(v.Path, encoded, 0o600)
}

// atomicWriteFile writes data to a temporary file in the same directory, enforces 0600 mode,
// flushes to disk via Sync(), closes the file descriptor, and atomically renames over targetPath.
func atomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create vault directory: %w", err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".vault-zero-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp vault file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp vault file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp vault file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp vault file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp vault file: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("atomic rename vault file: %w", err)
	}
	cleanup = false
	return nil
}

// EnsureEnv registers an environment if not already present.
func (v *Vault) EnsureEnv(env string) error {
	if err := ValidateEnvName(env); err != nil {
		return err
	}
	if v.Payload.Secrets[env] == nil {
		v.Payload.Secrets[env] = make(map[string]*SecretEntry)
	}
	for _, existing := range v.Payload.Environments {
		if existing == env {
			return nil
		}
	}
	v.Payload.Environments = append(v.Payload.Environments, env)
	return nil
}

// Set creates or updates a secret in the specified environment, preserving version history.
func (v *Vault) Set(env, key, value, note string, tags []string) (*SecretEntry, error) {
	if err := v.EnsureEnv(env); err != nil {
		return nil, err
	}
	if err := ValidateSecretKey(key); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	normTags := normalizeTags(tags)

	existing, exists := v.Payload.Secrets[env][key]
	if !exists {
		entry := &SecretEntry{
			Key:       key,
			Value:     value,
			Env:       env,
			Tags:      normTags,
			Note:      strings.TrimSpace(note),
			CreatedAt: now,
			UpdatedAt: now,
			RotatedAt: now,
			Version:   1,
		}
		v.Payload.Secrets[env][key] = entry
		return cloneEntry(entry), nil
	}

	// Preserve previous value in history when the secret value changes.
	if existing.Value != value {
		existing.History = append(existing.History, SecretVersion{
			Version:   existing.Version,
			Value:     existing.Value,
			UpdatedAt: existing.UpdatedAt,
			Note:      existing.Note,
		})
		if len(existing.History) > MaxVersionHistory {
			existing.History = existing.History[len(existing.History)-MaxVersionHistory:]
		}
		existing.Version++
		existing.Value = value
		existing.RotatedAt = now
	}

	if note != "" {
		existing.Note = strings.TrimSpace(note)
	}
	if tags != nil {
		existing.Tags = normTags
	}
	existing.UpdatedAt = now
	return cloneEntry(existing), nil
}

// Get retrieves a secret by environment and key.
func (v *Vault) Get(env, key string) (*SecretEntry, error) {
	if err := ValidateEnvName(env); err != nil {
		return nil, err
	}
	envMap, ok := v.Payload.Secrets[env]
	if !ok {
		return nil, fmt.Errorf("%w: %s/%s", ErrSecretNotFound, env, key)
	}
	entry, ok := envMap[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s/%s", ErrSecretNotFound, env, key)
	}
	return cloneEntry(entry), nil
}

// Delete removes a secret from the given environment.
func (v *Vault) Delete(env, key string) error {
	if err := ValidateEnvName(env); err != nil {
		return err
	}
	envMap, ok := v.Payload.Secrets[env]
	if !ok {
		return fmt.Errorf("%w: %s/%s", ErrSecretNotFound, env, key)
	}
	if _, ok := envMap[key]; !ok {
		return fmt.Errorf("%w: %s/%s", ErrSecretNotFound, env, key)
	}
	delete(envMap, key)
	return nil
}

// List returns secrets sorted deterministically. If env is empty, lists all environments.
func (v *Vault) List(env string) []*SecretEntry {
	var out []*SecretEntry
	if env != "" {
		envMap := v.Payload.Secrets[env]
		keys := make([]string, 0, len(envMap))
		for k := range envMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, cloneEntry(envMap[k]))
		}
		return out
	}

	envs := make([]string, 0, len(v.Payload.Secrets))
	for e := range v.Payload.Secrets {
		envs = append(envs, e)
	}
	sort.Strings(envs)
	for _, e := range envs {
		out = append(out, v.List(e)...)
	}
	return out
}

// EnvMap returns a plain key->value map for a single environment for in-RAM process injection.
func (v *Vault) EnvMap(env string) map[string]string {
	envMap := v.Payload.Secrets[env]
	out := make(map[string]string, len(envMap))
	for k, entry := range envMap {
		out[k] = entry.Value
	}
	return out
}

// RotateMaster re-encrypts the vault with a new master passphrase and fresh salt/nonce.
func (v *Vault) RotateMaster(newPassphrase []byte, newParams crypto.KDFParams) error {
	if len(newPassphrase) == 0 {
		return crypto.ErrEmptyPassphrase
	}
	if err := newParams.Validate(); err != nil {
		return err
	}
	v.KDFParams = newParams
	return v.Save(newPassphrase)
}

// ImportEnvFile parses a dotenv file and imports keys into the target environment.
func (v *Vault) ImportEnvFile(env, filePath string, overwrite bool) (*ImportReport, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open env file: %w", err)
	}
	defer f.Close()
	return v.ImportEnvReader(env, f, overwrite)
}

// ImportEnvReader parses dotenv syntax from an io.Reader and stores entries in env.
func (v *Vault) ImportEnvReader(env string, r io.Reader, overwrite bool) (*ImportReport, error) {
	if err := v.EnsureEnv(env); err != nil {
		return nil, err
	}
	pairs, err := ParseDotEnv(r)
	if err != nil {
		return nil, err
	}

	report := &ImportReport{
		Env:  env,
		Keys: make([]string, 0, len(pairs)),
	}
	for _, kv := range pairs {
		_, exists := v.Payload.Secrets[env][kv.Key]
		if exists && !overwrite {
			report.Skipped++
			continue
		}
		if _, err := v.Set(env, kv.Key, kv.Value, "imported from dotenv", []string{"imported"}); err != nil {
			return nil, err
		}
		if exists {
			report.Updated++
		} else {
			report.Imported++
		}
		report.Keys = append(report.Keys, kv.Key)
	}
	return report, nil
}

// EnvPair holds a parsed key-value pair from a .env stream.
type EnvPair struct {
	Key   string
	Value string
}

// ParseDotEnv parses standard .env syntax (comments, export prefix, single/double quotes, escapes).
func ParseDotEnv(r io.Reader) ([]EnvPair, error) {
	scanner := bufio.NewScanner(r)
	// Allow lines up to 1 MiB for long certificates or config strings.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var pairs []EnvPair
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			return nil, fmt.Errorf("dotenv syntax error on line %d: missing '='", lineNum)
		}

		key := strings.TrimSpace(line[:eqIdx])
		if err := ValidateSecretKey(key); err != nil {
			return nil, fmt.Errorf("dotenv line %d: %w", lineNum, err)
		}

		rawVal := strings.TrimSpace(line[eqIdx+1:])
		val, err := parseDotEnvValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("dotenv line %d (%s): %w", lineNum, key, err)
		}
		pairs = append(pairs, EnvPair{Key: key, Value: val})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read dotenv stream: %w", err)
	}
	return pairs, nil
}

func parseDotEnvValue(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	// Single-quoted literal value
	if strings.HasPrefix(raw, "'") {
		end := strings.IndexByte(raw[1:], '\'')
		if end < 0 {
			return "", errors.New("unterminated single-quoted string")
		}
		return raw[1 : 1+end], nil
	}
	// Double-quoted value with standard escape sequences
	if strings.HasPrefix(raw, "\"") {
		var sb strings.Builder
		escaped := false
		for i := 1; i < len(raw); i++ {
			ch := raw[i]
			if escaped {
				switch ch {
				case 'n':
					sb.WriteByte('\n')
				case 'r':
					sb.WriteByte('\r')
				case 't':
					sb.WriteByte('\t')
				case '"':
					sb.WriteByte('"')
				case '\\':
					sb.WriteByte('\\')
				default:
					sb.WriteByte('\\')
					sb.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				return sb.String(), nil
			}
			sb.WriteByte(ch)
		}
		return "", errors.New("unterminated double-quoted string")
	}

	// Unquoted value: strip trailing inline comment preceded by whitespace.
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i]), nil
		}
	}
	return raw, nil
}

// ExportTemplate generates a key-only .env.example skeleton.
// It strictly NEVER includes any secret values.
func (v *Vault) ExportTemplate(env string) string {
	var sb strings.Builder
	sb.WriteString("# Generated by vault-zero export-template\n")
	sb.WriteString(fmt.Sprintf("# Vault: %s | Environment: %s\n", v.Payload.VaultName, env))
	sb.WriteString("# Safe to commit: contains keys only, never secret values.\n\n")

	entries := v.List(env)
	for _, entry := range entries {
		if entry.Note != "" || len(entry.Tags) > 0 {
			meta := make([]string, 0, 2)
			if entry.Note != "" {
				// Prevent newline injection in comments.
				cleanNote := strings.ReplaceAll(strings.ReplaceAll(entry.Note, "\n", " "), "\r", " ")
				meta = append(meta, cleanNote)
			}
			if len(entry.Tags) > 0 {
				meta = append(meta, "tags="+strings.Join(entry.Tags, ","))
			}
			sb.WriteString("# " + strings.Join(meta, " | ") + "\n")
		}
		sb.WriteString(entry.Key + "=\n")
	}
	return sb.String()
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		clean := strings.ToLower(strings.TrimSpace(t))
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}

func cloneEntry(src *SecretEntry) *SecretEntry {
	if src == nil {
		return nil
	}
	cp := *src
	if src.Tags != nil {
		cp.Tags = append([]string(nil), src.Tags...)
	}
	if src.History != nil {
		cp.History = append([]SecretVersion(nil), src.History...)
	}
	return &cp
}
