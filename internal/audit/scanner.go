package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/xity4uu-a11y/vault-zero/internal/crypto"
	"github.com/xity4uu-a11y/vault-zero/internal/vault"
)

const (
	RotationMaxDays     = 90
	RotationWarningDays = 75
	MinEntropyBits      = 40.0
	MinSecretLength     = 12
)

// Severity classifies the urgency of an audit finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Finding describes a single secret hygiene issue without exposing the secret value.
type Finding struct {
	ID             string   `json:"id"`
	Rule           string   `json:"rule"`
	Severity       Severity `json:"severity"`
	Env            string   `json:"env"`
	Key            string   `json:"key"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation"`
}

// AuditMetrics captures aggregate local security hygiene statistics.
type AuditMetrics struct {
	HealthySecrets       int     `json:"healthy_secrets"`
	WeakEntropyCount     int     `json:"weak_entropy_count"`
	DuplicateValueCount  int     `json:"duplicate_value_count"`
	OverdueRotationCount int     `json:"overdue_rotation_count"`
	AverageEntropyBits   float64 `json:"average_entropy_bits"`
}

// Report is the complete local security hygiene assessment of a vault.
type Report struct {
	VaultName    string       `json:"vault_name"`
	Score        int          `json:"score"`
	Grade        string       `json:"grade"`
	TotalSecrets int          `json:"total_secrets"`
	Environments int          `json:"environments"`
	Findings     []Finding    `json:"findings"`
	Metrics      AuditMetrics `json:"metrics"`
	GeneratedAt  time.Time    `json:"generated_at"`
}

var weakDictionary = map[string]struct{}{
	"password": {}, "password123": {}, "admin": {}, "admin123": {},
	"secret": {}, "changeme": {}, "default": {}, "qwerty": {},
	"123456": {}, "12345678": {}, "123456789": {}, "letmein": {},
	"test": {}, "testing": {}, "root": {}, "guest": {},
}

type secretRef struct {
	Env string
	Key string
}

// Scan evaluates all secrets inside v at reference timestamp now (defaults to time.Now().UTC() if zero).
func Scan(v *vault.Vault, now time.Time) *Report {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	entries := v.List("")
	report := &Report{
		VaultName:    v.Payload.VaultName,
		TotalSecrets: len(entries),
		Environments: len(v.Payload.Environments),
		Findings:     make([]Finding, 0),
		GeneratedAt:  now,
	}

	if len(entries) == 0 {
		report.Score = 100
		report.Grade = "A"
		return report
	}

	// Track per-entry issue flags so HealthySecrets is accurate.
	flagged := make(map[string]bool, len(entries))
	markFlagged := func(env, key string) {
		flagged[env+"/"+key] = true
	}

	// Hash values with SHA-256 for safe duplicate detection without retaining raw values.
	valueHashes := make(map[string][]secretRef, len(entries))
	var totalEntropy float64
	findingSeq := 0
	nextID := func() string {
		findingSeq++
		return fmt.Sprintf("VZ-%03d", findingSeq)
	}

	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry.Value)
		if trimmed == "" {
			markFlagged(entry.Env, entry.Key)
			report.Metrics.WeakEntropyCount++
			report.Findings = append(report.Findings, Finding{
				ID:             nextID(),
				Rule:           "EMPTY_SECRET",
				Severity:       SeverityHigh,
				Env:            entry.Env,
				Key:            entry.Key,
				Message:        "Secret value is empty or whitespace-only.",
				Recommendation: "Assign a cryptographically random value via `vault-zero gen` or delete the unused key.",
			})
			continue
		}

		entropy := crypto.EstimateEntropyBits(entry.Value)
		totalEntropy += entropy

		// Rule 1: Weak entropy or common dictionary secret
		_, isCommon := weakDictionary[strings.ToLower(trimmed)]
		if isCommon || len(trimmed) < MinSecretLength || entropy < MinEntropyBits {
			markFlagged(entry.Env, entry.Key)
			report.Metrics.WeakEntropyCount++
			sev := SeverityMedium
			if entry.Env == "prod" || isCommon {
				sev = SeverityHigh
			}
			reason := fmt.Sprintf("Estimated entropy is %.1f bits (length %d).", entropy, len(trimmed))
			if isCommon {
				reason = "Secret matches a well-known weak dictionary value."
			}
			report.Findings = append(report.Findings, Finding{
				ID:             nextID(),
				Rule:           "WEAK_ENTROPY",
				Severity:       sev,
				Env:            entry.Env,
				Key:            entry.Key,
				Message:        reason,
				Recommendation: "Rotate this key using `vault-zero gen --length 32` (>= 128 bits of entropy).",
			})
		}

		// Rule 2: Rotation age > 90 days (or approaching 75 days)
		rotatedAt := entry.RotatedAt
		if rotatedAt.IsZero() {
			rotatedAt = entry.UpdatedAt
		}
		if !rotatedAt.IsZero() {
			ageDays := int(now.Sub(rotatedAt).Hours() / 24)
			if ageDays > RotationMaxDays {
				markFlagged(entry.Env, entry.Key)
				report.Metrics.OverdueRotationCount++
				sev := SeverityMedium
				if entry.Env == "prod" {
					sev = SeverityHigh
				}
				report.Findings = append(report.Findings, Finding{
					ID:             nextID(),
					Rule:           "ROTATION_OVERDUE",
					Severity:       sev,
					Env:            entry.Env,
					Key:            entry.Key,
					Message:        fmt.Sprintf("Secret has not been rotated for %d days (policy max: %d days).", ageDays, RotationMaxDays),
					Recommendation: "Rotate credential in the target service and update via `vault-zero set`.",
				})
			} else if ageDays >= RotationWarningDays {
				report.Findings = append(report.Findings, Finding{
					ID:             nextID(),
					Rule:           "ROTATION_DUE_SOON",
					Severity:       SeverityLow,
					Env:            entry.Env,
					Key:            entry.Key,
					Message:        fmt.Sprintf("Secret is %d days old and approaching the %d-day rotation threshold.", ageDays, RotationMaxDays),
					Recommendation: "Schedule credential rotation before reaching 90 days.",
				})
			}
		}

		// Index value hash for duplicate checks (ignore trivial short flags already flagged).
		if len(trimmed) >= 6 {
			sum := sha256.Sum256([]byte(entry.Value))
			h := hex.EncodeToString(sum[:])
			valueHashes[h] = append(valueHashes[h], secretRef{Env: entry.Env, Key: entry.Key})
		}
	}

	// Rule 3: Duplicate values across or within environments.
	// Sort hashes deterministically so finding IDs and order are reproducible.
	hashes := make([]string, 0, len(valueHashes))
	for h, refs := range valueHashes {
		if len(refs) > 1 {
			hashes = append(hashes, h)
		}
	}
	sort.Strings(hashes)

	for _, h := range hashes {
		refs := valueHashes[h]
		envsMap := make(map[string]struct{}, len(refs))
		labels := make([]string, 0, len(refs))
		touchesProd := false
		for _, r := range refs {
			envsMap[r.Env] = struct{}{}
			labels = append(labels, r.Env+"/"+r.Key)
			markFlagged(r.Env, r.Key)
			if r.Env == "prod" {
				touchesProd = true
			}
		}
		sort.Strings(labels)
		report.Metrics.DuplicateValueCount += len(refs)

		if len(envsMap) > 1 {
			sev := SeverityHigh
			if touchesProd {
				sev = SeverityCritical
			}
			report.Findings = append(report.Findings, Finding{
				ID:             nextID(),
				Rule:           "DUPLICATE_CROSS_ENV",
				Severity:       sev,
				Env:            refs[0].Env,
				Key:            refs[0].Key,
				Message:        fmt.Sprintf("Identical secret value reused across environments: %s.", strings.Join(labels, ", ")),
				Recommendation: "Isolate credentials per environment so a dev/staging compromise cannot pivot into production.",
			})
		} else {
			report.Findings = append(report.Findings, Finding{
				ID:             nextID(),
				Rule:           "DUPLICATE_SAME_ENV",
				Severity:       SeverityMedium,
				Env:            refs[0].Env,
				Key:            refs[0].Key,
				Message:        fmt.Sprintf("Identical secret value shared by multiple keys in %s: %s.", refs[0].Env, strings.Join(labels, ", ")),
				Recommendation: "Provision independent credentials per service or key.",
			})
		}
	}

	// Sort findings by severity descending, then env + key.
	severityRank := map[Severity]int{
		SeverityCritical: 4,
		SeverityHigh:     3,
		SeverityMedium:   2,
		SeverityLow:      1,
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		ri, rj := severityRank[report.Findings[i].Severity], severityRank[report.Findings[j].Severity]
		if ri != rj {
			return ri > rj
		}
		if report.Findings[i].Env != report.Findings[j].Env {
			return report.Findings[i].Env < report.Findings[j].Env
		}
		return report.Findings[i].Key < report.Findings[j].Key
	})

	// Compute score (0..100)
	penalty := 0
	for _, f := range report.Findings {
		switch f.Severity {
		case SeverityCritical:
			penalty += 25
		case SeverityHigh:
			penalty += 15
		case SeverityMedium:
			penalty += 8
		case SeverityLow:
			penalty += 3
		}
	}
	score := 100 - penalty
	if score < 0 {
		score = 0
	}

	report.Score = score
	report.Grade = scoreToGrade(score)
	report.Metrics.HealthySecrets = len(entries) - len(flagged)
	if report.Metrics.HealthySecrets < 0 {
		report.Metrics.HealthySecrets = 0
	}
	report.Metrics.AverageEntropyBits = math.Round((totalEntropy/float64(len(entries)))*10) / 10
	return report
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}
