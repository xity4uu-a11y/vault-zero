package plugins

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	idRegex     = regexp.MustCompile(`^[a-z][a-z0-9-]{2,63}$`)
	semverRegex = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

	validCategories = map[string]struct{}{
		"runtime":       {},
		"container":     {},
		"git-security":  {},
		"compliance":    {},
		"orchestration": {},
	}
	validHooks = map[string]struct{}{
		"pre-run":    {},
		"post-run":   {},
		"pre-commit": {},
		"audit":      {},
		"export":     {},
	}
	validPermissions = map[string]struct{}{
		"read-secrets":  {},
		"read-metadata": {},
		"inject-env":    {},
		"scan-staged":   {},
		"export-sealed": {},
		"audit-report":  {},
	}
)

// Manifest defines a community CLI integration manifest under plugins/*.json.
type Manifest struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Version        string         `json:"version"`
	Description    string         `json:"description"`
	Category       string         `json:"category"`
	Author         string         `json:"author"`
	Command        string         `json:"command"`
	ArgsTemplate   []string       `json:"args_template"`
	Hooks          []string       `json:"hooks"`
	Permissions    []string       `json:"permissions"`
	ExampleUsage   string         `json:"example_usage,omitempty"`
	ConfigDefaults map[string]any `json:"config_defaults,omitempty"`
}

// ValidationResult reports validation status for a single manifest file.
type ValidationResult struct {
	File   string   `json:"file"`
	ID     string   `json:"id"`
	Valid  bool     `json:"valid"`
	Errors []string `json:"errors,omitempty"`
}

// ValidateManifest enforces strict schema, naming, and permission rules.
func ValidateManifest(m *Manifest, expectedFileBase string) []string {
	var errs []string
	if m == nil {
		return []string{"manifest is nil"}
	}

	if !idRegex.MatchString(m.ID) {
		errs = append(errs, fmt.Sprintf("invalid id %q (must match ^[a-z][a-z0-9-]{2,63}$)", m.ID))
	} else if expectedFileBase != "" && m.ID != expectedFileBase {
		errs = append(errs, fmt.Sprintf("id %q must match filename stem %q", m.ID, expectedFileBase))
	}

	if len(strings.TrimSpace(m.Name)) < 3 || len(m.Name) > 80 {
		errs = append(errs, "name length must be between 3 and 80 characters")
	}
	if !semverRegex.MatchString(m.Version) {
		errs = append(errs, fmt.Sprintf("invalid semver version %q", m.Version))
	}
	if len(strings.TrimSpace(m.Description)) < 16 || len(m.Description) > 280 {
		errs = append(errs, "description length must be between 16 and 280 characters")
	}
	if _, ok := validCategories[m.Category]; !ok {
		errs = append(errs, fmt.Sprintf("unsupported category %q", m.Category))
	}
	if len(strings.TrimSpace(m.Author)) < 2 || len(m.Author) > 64 {
		errs = append(errs, "author length must be between 2 and 64 characters")
	}
	if len(strings.TrimSpace(m.Command)) < 1 || len(m.Command) > 64 {
		errs = append(errs, "command must be 1..64 non-empty characters")
	}
	if len(m.ArgsTemplate) == 0 {
		errs = append(errs, "args_template must contain at least one argument")
	}
	for i, arg := range m.ArgsTemplate {
		if strings.TrimSpace(arg) == "" {
			errs = append(errs, fmt.Sprintf("args_template[%d] must not be empty", i))
		}
	}

	if len(m.Hooks) == 0 {
		errs = append(errs, "hooks must contain at least one entry")
	}
	for _, h := range m.Hooks {
		if _, ok := validHooks[h]; !ok {
			errs = append(errs, fmt.Sprintf("unsupported hook %q", h))
		}
	}

	if len(m.Permissions) == 0 {
		errs = append(errs, "permissions must contain at least one entry")
	}
	for _, p := range m.Permissions {
		if _, ok := validPermissions[p]; !ok {
			errs = append(errs, fmt.Sprintf("unsupported permission %q", p))
		}
	}

	for k, v := range m.ConfigDefaults {
		switch v.(type) {
		case string, float64, bool:
		default:
			errs = append(errs, fmt.Sprintf("config_defaults[%q] must be string, number, or boolean", k))
		}
	}

	return errs
}

// LoadDir loads and validates all plugin manifests (*.json except schema.json) inside dir.
func LoadDir(dir string) ([]Manifest, []ValidationResult, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read plugins dir %q: %w", dir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || name == "schema.json" {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)

	if len(files) == 0 {
		return nil, nil, errors.New("no plugin manifest files found")
	}

	manifests := make([]Manifest, 0, len(files))
	results := make([]ValidationResult, 0, len(files))
	seenIDs := make(map[string]string, len(files))

	for _, name := range files {
		fullPath := filepath.Join(dir, name)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			results = append(results, ValidationResult{
				File:   name,
				Valid:  false,
				Errors: []string{fmt.Sprintf("read error: %v", err)},
			})
			continue
		}

		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var m Manifest
		if err := dec.Decode(&m); err != nil {
			results = append(results, ValidationResult{
				File:   name,
				Valid:  false,
				Errors: []string{fmt.Sprintf("json schema parse error: %v", err)},
			})
			continue
		}

		stem := strings.TrimSuffix(name, ".json")
		errs := ValidateManifest(&m, stem)
		if prevFile, dup := seenIDs[m.ID]; dup && m.ID != "" {
			errs = append(errs, fmt.Sprintf("duplicate plugin id %q (already declared in %s)", m.ID, prevFile))
		} else if m.ID != "" {
			seenIDs[m.ID] = name
		}

		valid := len(errs) == 0
		results = append(results, ValidationResult{
			File:   name,
			ID:     m.ID,
			Valid:  valid,
			Errors: errs,
		})
		if valid {
			manifests = append(manifests, m)
		}
	}

	return manifests, results, nil
}
