package codex

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/base64"
)

func makeTestSIWCJWT(payloadJSON string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return header + "." + payload + ".sig"
}

func TestExtractSIWCIdentity(t *testing.T) {
	fullToken := makeTestSIWCJWT(`{"email":"alice@example.com","sub":"user-sub-1","https://api.openai.com/auth":{"chatgpt_account_id":"acct-1","chatgpt_plan_type":"plus"}}`)
	full := ExtractSIWCIdentity(&CodexSIWCTokenData{IDToken: fullToken})
	if full.Email != "alice@example.com" || full.AccountID != "acct-1" || full.Subject != "user-sub-1" || full.PlanType != "plus" {
		t.Fatalf("ExtractSIWCIdentity(full) = %#v", full)
	}
	if key := full.IdentityKey("oaiapp_1", "dev-1"); key != "acct-1" {
		t.Fatalf("IdentityKey = %q, want acct-1", key)
	}

	// Missing chatgpt_plan_type must stay empty rather than defaulting to "free".
	oidcOnlyToken := makeTestSIWCJWT(`{"email":"bob@example.com","sub":"oidc-sub-2"}`)
	oidcOnly := ExtractSIWCIdentity(&CodexSIWCTokenData{IDToken: oidcOnlyToken})
	if oidcOnly.Email != "bob@example.com" || oidcOnly.AccountID != "" || oidcOnly.Subject != "oidc-sub-2" || oidcOnly.PlanType != "" {
		t.Fatalf("ExtractSIWCIdentity(oidcOnly) = %#v", oidcOnly)
	}
	if key := oidcOnly.IdentityKey("oaiapp_2", "dev-2"); key != "oidc-sub-2" {
		t.Fatalf("IdentityKey(oidcOnly) = %q, want oidc-sub-2", key)
	}

	invalid := ExtractSIWCIdentity(&CodexSIWCTokenData{IDToken: "not-a-jwt"})
	if invalid != (SIWCIdentity{}) {
		t.Fatalf("ExtractSIWCIdentity(invalid) = %#v, want zero", invalid)
	}
	if key := invalid.IdentityKey("oaiapp_fallback", "dev-3"); key != "oaiapp_fallback" {
		t.Fatalf("IdentityKey(fallback) = %q, want oaiapp_fallback", key)
	}
}

func TestSIWCCredentialFileName(t *testing.T) {
	first := SIWCCredentialFileName("alice@example.com", "plus", "acct-1")
	second := SIWCCredentialFileName("alice@example.com", "plus", "acct-2")
	if first == second {
		t.Fatalf("distinct accounts collided on filename %q", first)
	}
	if !strings.HasPrefix(first, "codex-siwc-") || !strings.HasSuffix(first, "-alice@example.com-plus.json") {
		t.Fatalf("unexpected filename %q", first)
	}
	if !filepath.IsLocal(first) {
		t.Fatalf("filename %q is not local", first)
	}

	noPlan := SIWCCredentialFileName("bob@example.com", "", "sub-1")
	if !strings.HasPrefix(noPlan, "codex-siwc-") || !strings.HasSuffix(noPlan, "-bob@example.com.json") {
		t.Fatalf("unexpected noPlan filename %q", noPlan)
	}

	noEmail := SIWCCredentialFileName("", "", "oaiapp_123")
	if !strings.HasPrefix(noEmail, "codex-siwc-") || !strings.HasSuffix(noEmail, ".json") {
		t.Fatalf("unexpected noEmail filename %q", noEmail)
	}

	unsafe := SIWCCredentialFileName("../evil/../../user@example.com", "Pro Team", "acct-unsafe")
	if !filepath.IsLocal(unsafe) || strings.Contains(unsafe, "..") || strings.ContainsAny(unsafe, `/\`) {
		t.Fatalf("unsafe filename leaked traversal: %q", unsafe)
	}

	longEmail := SIWCCredentialFileName(strings.Repeat("a", 200)+"@example.com", "plus", "acct-long")
	if len(longEmail) > 140 || !filepath.IsLocal(longEmail) {
		t.Fatalf("long filename not bounded: len=%d name=%q", len(longEmail), longEmail)
	}

	fallback := SIWCCredentialFileName("", "", "")
	if fallback != "codex-siwc.json" {
		t.Fatalf("fallback = %q, want codex-siwc.json", fallback)
	}
}

func TestBuildStandaloneSIWCMetadata(t *testing.T) {
	idToken := makeTestSIWCJWT(`{"email":"solo@example.com","https://api.openai.com/auth":{"chatgpt_account_id":"acct-solo","chatgpt_plan_type":"pro"}}`)
	meta := BuildStandaloneSIWCMetadata(&CodexSIWCTokenData{
		AccessToken:  "siwc-access",
		RefreshToken: "siwc-refresh",
		IDToken:      idToken,
		ClientID:     "oaiapp_solo",
		DeviceID:     "e61bbe28-07ef-466d-8e5d-a344f94ab305",
		Expire:       "2035-01-01T00:00:00Z",
		LastRefresh:  "2034-12-31T23:00:00Z",
	}, "http://127.0.0.1:7890")

	if meta["type"] != "codex" || meta["use_siwc"] != true {
		t.Fatalf("unexpected type/use_siwc: %#v", meta)
	}
	if meta["email"] != "solo@example.com" || meta["account_id"] != "acct-solo" || meta["plan_type"] != "pro" || meta["proxy_url"] != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected identity/proxy metadata: %#v", meta)
	}
	if _, hasOuterAccess := meta["access_token"]; hasOuterAccess {
		t.Fatalf("standalone SIWC metadata should not include outer access_token: %#v", meta)
	}
	if _, hasOuterRefresh := meta["refresh_token"]; hasOuterRefresh {
		t.Fatalf("standalone SIWC metadata should not include outer refresh_token: %#v", meta)
	}
	siwcSection, ok := meta["siwc"].(map[string]any)
	if !ok || siwcSection["access_token"] != "siwc-access" || siwcSection["client_id"] != "oaiapp_solo" {
		t.Fatalf("unexpected siwc section: %#v", meta["siwc"])
	}
}
