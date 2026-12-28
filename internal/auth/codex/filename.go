package codex

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
)

// CredentialFileName returns the filename used to persist Codex OAuth credentials.
// The account hash is included when available to keep accounts with the same email
// and plan distinct. The legacy email-based format remains the fallback.
func CredentialFileName(email, planType, hashAccountID string, includeProviderPrefix bool) string {
	email = strings.TrimSpace(email)
	plan := normalizePlanTypeForFilename(planType)
	hashAccountID = strings.TrimSpace(hashAccountID)

	prefix := ""
	if includeProviderPrefix {
		prefix = "codex"
	}

	if hashAccountID != "" {
		if plan == "" {
			return fmt.Sprintf("%s-%s-%s.json", prefix, hashAccountID, email)
		}
		return fmt.Sprintf("%s-%s-%s-%s.json", prefix, hashAccountID, email, plan)
	}
	if plan == "" {
		return fmt.Sprintf("%s-%s.json", prefix, email)
	}
	return fmt.Sprintf("%s-%s-%s.json", prefix, email, plan)
}

// SIWCCredentialFileName returns a safe, deterministic filename for a standalone
// Sign in with ChatGPT (SIWC) Codex credential. The "codex-siwc-" prefix avoids
// colliding with dual-partition Codex OAuth credential files for the same account.
func SIWCCredentialFileName(email, planType, identityKey string) string {
	safeEmail := sanitizeSIWCEmailForFilename(email)
	plan := normalizePlanTypeForFilename(planType)

	hashSource := strings.TrimSpace(identityKey)
	if hashSource == "" && strings.TrimSpace(email) != "" {
		hashSource = strings.ToLower(strings.TrimSpace(email))
	}
	hashID := ""
	if hashSource != "" {
		digest := sha256.Sum256([]byte(hashSource))
		hashID = hex.EncodeToString(digest[:])[:8]
	}

	parts := []string{"codex", "siwc"}
	if hashID != "" {
		parts = append(parts, hashID)
	}
	if safeEmail != "" {
		parts = append(parts, safeEmail)
	}
	if plan != "" {
		parts = append(parts, plan)
	}
	return strings.Join(parts, "-") + ".json"
}

func sanitizeSIWCEmailForFilename(email string) string {
	email = strings.TrimSpace(email)
	if email == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(email))
	for _, r := range email {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '@', r == '.', r == '_', r == '-', r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	sanitized := strings.Trim(b.String(), "._-")
	for strings.Contains(sanitized, "..") {
		sanitized = strings.ReplaceAll(sanitized, "..", "_")
	}
	if len(sanitized) > 96 {
		sanitized = sanitized[:96]
		sanitized = strings.TrimRight(sanitized, "._-")
	}
	if sanitized == "" || sanitized == "." || sanitized == ".." {
		return ""
	}
	return sanitized
}

func normalizePlanTypeForFilename(planType string) string {
	planType = strings.TrimSpace(planType)
	if planType == "" {
		return ""
	}

	parts := strings.FieldsFunc(planType, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(parts) == 0 {
		return ""
	}

	for i, part := range parts {
		parts[i] = strings.ToLower(strings.TrimSpace(part))
	}
	return strings.Join(parts, "-")
}
