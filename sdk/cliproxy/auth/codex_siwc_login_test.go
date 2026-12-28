package auth

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func makeManagerSIWCTestJWT(payloadJSON string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return header + "." + payload + ".sig"
}

func TestManagerCreateCodexSIWC(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	manager := NewManager(nil, nil, nil)
	manager.SetConfig(cfg)

	idToken := makeManagerSIWCTestJWT(`{"email":"solo@example.com","sub":"sub-1","https://api.openai.com/auth":{"chatgpt_account_id":"acct-solo","chatgpt_plan_type":"plus"}}`)
	tokenData := &codex.CodexSIWCTokenData{
		AccessToken:  "siwc-access-1",
		RefreshToken: "siwc-refresh-1",
		IDToken:      idToken,
		ClientID:     "oaiapp_solo",
		DeviceID:     "e61bbe28-07ef-466d-8e5d-a344f94ab305",
		Expire:       "2035-01-01T00:00:00Z",
		ExpiresAt:    "2035-01-01T00:00:00Z",
		LastRefresh:  "2034-12-31T23:00:00Z",
	}

	created, errCreate := manager.CreateCodexSIWC(context.Background(), tokenData, "http://127.0.0.1:7890")
	if errCreate != nil {
		t.Fatalf("CreateCodexSIWC error: %v", errCreate)
	}
	if created == nil || !strings.HasPrefix(created.FileName, "codex-siwc-") {
		t.Fatalf("unexpected created auth: %#v", created)
	}
	if !IsCodexUseSIWC(created) || !IsCodexSIWCOnly(created) {
		t.Fatalf("created auth should be SIWC-only: use_siwc=%v siwc_only=%v", IsCodexUseSIWC(created), IsCodexSIWCOnly(created))
	}
	if created.CodexSIWCStatus(time.Now()) != SIWCStatusValid {
		t.Fatalf("CodexSIWCStatus = %q, want valid", created.CodexSIWCStatus(time.Now()))
	}
	if created.ProxyURL != "http://127.0.0.1:7890" || created.Label != "solo@example.com" || created.Attributes["plan_type"] != "plus" {
		t.Fatalf("unexpected created fields: proxy=%q label=%q attrs=%v", created.ProxyURL, created.Label, created.Attributes)
	}
	if _, ok := manager.GetByID(created.ID); !ok {
		t.Fatalf("created auth %q not published in manager", created.ID)
	}

	path := filepath.Join(dir, created.FileName)
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("ReadFile error: %v", errRead)
	}
	if ojson.GetBytes(raw, "access_token").Exists() || ojson.GetBytes(raw, "siwc.access_token").String() != "siwc-access-1" {
		t.Fatalf("unexpected persisted file: %s", raw)
	}

	// Home mode must be rejected.
	manager.SetConfig(&config.Config{AuthDir: dir, Home: config.HomeConfig{Enabled: true}})
	if _, errHome := manager.CreateCodexSIWC(context.Background(), tokenData, ""); errHome == nil {
		t.Fatal("expected Home mode to reject CreateCodexSIWC")
	}
}

func TestManagerStandaloneSIWCSelectionSkipsOuterRequiredRequests(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(2 * time.Hour).Format(time.RFC3339)

	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	var pickedAuthID string
	var usedSIWC bool
	manager.RegisterExecutor(&recordingSIWCExecutor{
		id: "codex",
		onExecute: func(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			pickedAuthID = auth.ID
			usedSIWC = IsCodexUseSIWCForRequest(ctx, auth, opts.Headers)
			return cliproxyexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
		},
	})

	siwcOnly := &Auth{
		ID:       "codex-siwc-only.json",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":     "codex",
			"use_siwc": true,
			"siwc": map[string]any{
				"access_token":  "siwc-only-token",
				"refresh_token": "siwc-only-refresh",
				"client_id":     "oaiapp_only",
				"expired":       future,
				"expires_at":    future,
			},
		},
	}
	outerValid := &Auth{
		ID:       "codex-outer-valid.json",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "codex",
			"access_token":  "outer-valid-token",
			"refresh_token": "outer-valid-refresh",
			"expired":       future,
		},
	}

	registerTestCodexModels(t, siwcOnly.ID)
	registerTestCodexModels(t, outerValid.ID)
	if _, err := manager.Register(context.Background(), siwcOnly); err != nil {
		t.Fatalf("Register siwcOnly: %v", err)
	}

	// 1. Standard non-Codex request succeeds with standalone SIWC credential alone.
	if _, errExec := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
		Model:   "gpt-5.4",
		Payload: []byte(`{"model":"gpt-5.4","input":"hi"}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai-response"),
		Headers:      http.Header{"User-Agent": []string{"OpenAI-Python/2.0"}},
	}); errExec != nil {
		t.Fatalf("expected standard request to succeed on SIWC-only auth, got: %v", errExec)
	}
	if pickedAuthID != siwcOnly.ID || !usedSIWC {
		t.Fatalf("picked=%q usedSIWC=%v, want %q/true", pickedAuthID, usedSIWC, siwcOnly.ID)
	}

	// 2. Codex CLI normal requests can use standalone SIWC credentials directly
	// (respecting priority), while outer-required operations still require outer Codex OAuth.
	if _, errCodexOnly := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
		Model:   "gpt-5.4",
		Payload: []byte(`{"model":"gpt-5.4","input":"hi"}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai-response"),
		Headers:      http.Header{"User-Agent": []string{"codex-tui/0.177.4"}},
	}); errCodexOnly != nil {
		t.Fatalf("expected Codex CLI normal request to succeed on standalone SIWC credential, got: %v", errCodexOnly)
	}
	if pickedAuthID != siwcOnly.ID || !usedSIWC {
		t.Fatalf("Codex CLI normal request picked=%q usedSIWC=%v, want %q/true", pickedAuthID, usedSIWC, siwcOnly.ID)
	}

	// Remote compaction without an outer credential must skip SIWC-only auth.
	if _, errCompactOnly := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
		Model:   "gpt-5.4",
		Payload: []byte(`{"model":"gpt-5.4","input":[{"role":"user","content":"hi"},{"type":"compaction_trigger"}]}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai-response"),
		Headers:      http.Header{"User-Agent": []string{"codex-tui/0.177.4"}},
	}); errCompactOnly == nil {
		t.Fatal("expected compaction_trigger request to skip SIWC-only credential when no outer credential is registered")
	}

	// 3. Alpha Search policy rejects standalone SIWC credential.
	if CredentialPolicyAllows(CredentialPolicyCodexAlphaSearchV1, siwcOnly) {
		t.Fatal("CredentialPolicyCodexAlphaSearchV1 must reject SIWC-only credential")
	}

	// 4. Register an outer-valid Codex credential with lower priority:
	// Codex CLI normal requests prefer higher-priority siwcOnly, while Images,
	// remote compaction, and Alpha Search skip siwcOnly and pick outerValid.
	siwcOnly.Attributes = map[string]string{"priority": "15"}
	if _, err := manager.Update(context.Background(), siwcOnly); err != nil {
		t.Fatalf("Update siwcOnly priority: %v", err)
	}
	outerValid.Attributes = map[string]string{"priority": "10"}
	if _, err := manager.Register(context.Background(), outerValid); err != nil {
		t.Fatalf("Register outerValid: %v", err)
	}
	for i := 0; i < 4; i++ {
		pickedAuthID = ""
		usedSIWC = false
		if _, errCodex := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
			Model:   "gpt-5.4",
			Payload: []byte(`{"model":"gpt-5.4","input":"hi"}`),
		}, cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai-response"),
			Headers:      http.Header{"User-Agent": []string{"codex-tui/0.177.4"}},
		}); errCodex != nil {
			t.Fatalf("Codex CLI request %d failed: %v", i, errCodex)
		}
		if pickedAuthID != siwcOnly.ID || !usedSIWC {
			t.Fatalf("Codex CLI request %d picked=%q usedSIWC=%v, want %q/true", i, pickedAuthID, usedSIWC, siwcOnly.ID)
		}
	}

	for i := 0; i < 4; i++ {
		pickedAuthID = ""
		if _, errImg := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
			Model:   "gpt-image-2.6",
			Payload: []byte(`{"model":"gpt-image-2.6","prompt":"a cat"}`),
		}, cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai-image"),
			Headers:      http.Header{"User-Agent": []string{"OpenAI-Python/2.0"}},
			Metadata:     map[string]any{"request_path": "/v1/images/generations"},
		}); errImg != nil {
			t.Fatalf("Images request %d failed: %v", i, errImg)
		}
		if pickedAuthID != outerValid.ID {
			t.Fatalf("Images request %d picked %q, want %q", i, pickedAuthID, outerValid.ID)
		}
	}

	if !CredentialPolicyAllows(CredentialPolicyCodexAlphaSearchV1, outerValid) {
		t.Fatal("CredentialPolicyCodexAlphaSearchV1 must allow outer-valid Codex OAuth credential")
	}

	// 5. Remote compaction (/responses/compact) skips siwcOnly and picks outerValid with outer OAuth track.
	for i := 0; i < 4; i++ {
		pickedAuthID = ""
		usedSIWC = true
		if _, errCompact := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
			Model:   "gpt-5.4",
			Payload: []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"hi"}]}`),
		}, cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai-response"),
			Alt:          "responses/compact",
			Headers:      http.Header{"User-Agent": []string{"OpenAI-Python/2.0"}},
		}); errCompact != nil {
			t.Fatalf("Compact request %d failed: %v", i, errCompact)
		}
		if pickedAuthID != outerValid.ID || usedSIWC {
			t.Fatalf("Compact request %d picked=%q usedSIWC=%v, want %q/false", i, pickedAuthID, usedSIWC, outerValid.ID)
		}
	}
}

func TestManagerCompactRoutesToOuterCodexWithoutBreakingSIWCSessionAffinity(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(2 * time.Hour).Format(time.RFC3339)

	for _, userAgent := range []string{"OpenAI-Python/2.0", "codex-tui/0.177.4"} {
		for _, rebindMode := range []string{SessionAffinityRebindOnAny, SessionAffinityRebindOnQuota, SessionAffinityRebindOnNever} {
			t.Run("ua_"+userAgent+"/rebind_"+rebindMode, func(t *testing.T) {
				selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
					Fallback: &FillFirstSelector{},
					TTL:      time.Hour,
					RebindOn: rebindMode,
				})
				t.Cleanup(selector.Stop)

				manager := NewManager(nil, selector, nil)
				var pickedAuthID string
				var usedSIWC bool
				manager.RegisterExecutor(&recordingSIWCExecutor{
					id: "codex",
					onExecute: func(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
						pickedAuthID = auth.ID
						usedSIWC = IsCodexUseSIWCForRequest(ctx, auth, opts.Headers)
						return cliproxyexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
					},
				})

				// ID "a-..." sorts first under FillFirstSelector so Turn 1 binds the session to SIWC-only.
				siwcOnly := &Auth{
					ID:       "a-codex-siwc-only-" + userAgent + "-" + rebindMode + ".json",
					Provider: "codex",
					Status:   StatusActive,
					Metadata: map[string]any{
						"type":     "codex",
						"use_siwc": true,
						"siwc": map[string]any{
							"access_token":  "siwc-only-token",
							"refresh_token": "siwc-only-refresh",
							"client_id":     "oaiapp_only",
							"expired":       future,
							"expires_at":    future,
						},
					},
				}
				outerValid := &Auth{
					ID:       "b-codex-outer-oauth-" + userAgent + "-" + rebindMode + ".json",
					Provider: "codex",
					Status:   StatusActive,
					Metadata: map[string]any{
						"type":          "codex",
						"access_token":  "outer-valid-token",
						"refresh_token": "outer-valid-refresh",
						"expired":       future,
					},
				}

				registerTestCodexModels(t, siwcOnly.ID)
				registerTestCodexModels(t, outerValid.ID)
				if _, err := manager.Register(context.Background(), siwcOnly); err != nil {
					t.Fatalf("Register siwcOnly: %v", err)
				}
				if _, err := manager.Register(context.Background(), outerValid); err != nil {
					t.Fatalf("Register outerValid: %v", err)
				}

				sessionHeaders := http.Header{
					"User-Agent": {userAgent},
					"Session-Id": {"sess-compact-siwc-" + userAgent + "-" + rebindMode},
				}

				// Turn 1: standard /v1/responses binds the session to siwcOnly.
				if _, errTurn1 := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
					Model:   "gpt-5.4",
					Payload: []byte(`{"model":"gpt-5.4","input":"turn 1"}`),
				}, cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FromString("openai-response"),
					Headers:      sessionHeaders.Clone(),
				}); errTurn1 != nil {
					t.Fatalf("Turn 1 failed: %v", errTurn1)
				}
				if pickedAuthID != siwcOnly.ID || !usedSIWC {
					t.Fatalf("Turn 1 picked=%q usedSIWC=%v, want %q/true", pickedAuthID, usedSIWC, siwcOnly.ID)
				}

				// Turn 2: /v1/responses/compact transparently routes to outerValid without failing or rebinding.
				pickedAuthID = ""
				usedSIWC = true
				if _, errTurn2 := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
					Model:   "gpt-5.4",
					Payload: []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"turn 1"}]}`),
				}, cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FromString("openai-response"),
					Alt:          "responses/compact",
					Headers:      sessionHeaders.Clone(),
				}); errTurn2 != nil {
					t.Fatalf("Turn 2 compact failed: %v", errTurn2)
				}
				if pickedAuthID != outerValid.ID || usedSIWC {
					t.Fatalf("Turn 2 compact picked=%q usedSIWC=%v, want %q/false", pickedAuthID, usedSIWC, outerValid.ID)
				}

				// Turn 2b: /v1/responses with compaction_trigger also routes to outerValid without rebinding.
				pickedAuthID = ""
				usedSIWC = true
				if _, errTurn2b := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
					Model:   "gpt-5.4",
					Payload: []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"turn 1"},{"type":"compaction_trigger"}]}`),
				}, cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FromString("openai-response"),
					Headers:      sessionHeaders.Clone(),
				}); errTurn2b != nil {
					t.Fatalf("Turn 2b compaction_trigger failed: %v", errTurn2b)
				}
				if pickedAuthID != outerValid.ID || usedSIWC {
					t.Fatalf("Turn 2b compaction_trigger picked=%q usedSIWC=%v, want %q/false", pickedAuthID, usedSIWC, outerValid.ID)
				}

				// Turn 3: subsequent standard /v1/responses still uses the preserved siwcOnly binding.
				pickedAuthID = ""
				usedSIWC = false
				if _, errTurn3 := manager.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{
					Model:   "gpt-5.4",
					Payload: []byte(`{"model":"gpt-5.4","input":"turn 3"}`),
				}, cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FromString("openai-response"),
					Headers:      sessionHeaders.Clone(),
				}); errTurn3 != nil {
					t.Fatalf("Turn 3 failed: %v", errTurn3)
				}
				if pickedAuthID != siwcOnly.ID || !usedSIWC {
					t.Fatalf("Turn 3 picked=%q usedSIWC=%v, want preserved %q/true", pickedAuthID, usedSIWC, siwcOnly.ID)
				}
			})
		}
	}
}

func TestSubscriptionSharingUsageLimitCooldownLadder(t *testing.T) {
	const body = `{"error":{"message":"The ChatGPT user has reached their Subscription Sharing usage limit.","type":"invalid_request_error","param":null,"code":"subscription_sharing_usage_limit_exceeded"},"sequence_number":3}`
	base := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)

	auth := &Auth{
		ID:       "codex-siwc-ladder.json",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{"type": "codex", "use_siwc": true},
	}
	result := Result{
		AuthID:          auth.ID,
		Provider:        "codex",
		Model:           "gpt-6.3-astra",
		CredentialScope: true,
		Error:           &Error{HTTPStatus: http.StatusTooManyRequests, Message: body},
	}

	steps := []struct {
		at          time.Time
		wantDelay   time.Duration
		wantBackoff int
	}{
		{at: base, wantDelay: 30 * time.Minute, wantBackoff: 1},
		// Concurrent failure while window is still open must reuse the 30m window without escalating.
		{at: base.Add(5 * time.Minute), wantDelay: 25 * time.Minute, wantBackoff: 1},
		{at: base.Add(31 * time.Minute), wantDelay: time.Hour, wantBackoff: 2},
		{at: base.Add(92 * time.Minute), wantDelay: 2 * time.Hour, wantBackoff: 3},
		{at: base.Add(213 * time.Minute), wantDelay: 5 * time.Hour, wantBackoff: 3},
		// Capped at 5h on repeated exhaustions.
		{at: base.Add(514 * time.Minute), wantDelay: 5 * time.Hour, wantBackoff: 3},
	}

	for i, step := range steps {
		ApplyCredentialResult(auth, result, step.at, CredentialResultPolicy{})
		wantRecoverAt := step.at.Add(step.wantDelay)
		if !auth.Quota.Exceeded || auth.Quota.Reason != "credential_quota" {
			t.Fatalf("step %d: expected active credential_quota, got %+v", i, auth.Quota)
		}
		if !auth.Quota.NextRecoverAt.Equal(wantRecoverAt) {
			t.Fatalf("step %d: NextRecoverAt = %v, want %v (delay=%v)", i, auth.Quota.NextRecoverAt, wantRecoverAt, auth.Quota.NextRecoverAt.Sub(step.at))
		}
		if auth.Quota.BackoffLevel != step.wantBackoff {
			t.Fatalf("step %d: BackoffLevel = %d, want %d", i, auth.Quota.BackoffLevel, step.wantBackoff)
		}
		if !auth.NextRetryAfter.Equal(wantRecoverAt) {
			t.Fatalf("step %d: NextRetryAfter = %v, want %v", i, auth.NextRetryAfter, wantRecoverAt)
		}
	}

	t.Run("explicit retry-after still wins", func(t *testing.T) {
		explicit := 45 * time.Minute
		a := &Auth{ID: "codex-siwc-explicit.json", Provider: "codex", Status: StatusActive}
		r := result
		r.AuthID = a.ID
		r.RetryAfter = &explicit
		ApplyCredentialResult(a, r, base, CredentialResultPolicy{})
		if got := a.Quota.NextRecoverAt.Sub(base); got != explicit {
			t.Fatalf("explicit RetryAfter cooldown = %v, want %v", got, explicit)
		}
	})

	t.Run("ordinary 429 still uses generic 1s backoff", func(t *testing.T) {
		a := &Auth{ID: "codex-generic-429.json", Provider: "codex", Status: StatusActive}
		r := Result{
			AuthID:          a.ID,
			Provider:        "codex",
			Model:           "gpt-6.3-astra",
			CredentialScope: true,
			Error:           &Error{HTTPStatus: http.StatusTooManyRequests, Message: `{"error":{"type":"rate_limit_error","message":"slow down"}}`},
		}
		ApplyCredentialResult(a, r, base, CredentialResultPolicy{})
		if got := a.Quota.NextRecoverAt.Sub(base); got != quotaBackoffBase {
			t.Fatalf("generic 429 cooldown = %v, want %v", got, quotaBackoffBase)
		}
	})
}

func TestSubscriptionSharingLocalFiveHourWindowCooldown(t *testing.T) {
	const body = `{"error":{"message":"The ChatGPT user has reached their Subscription Sharing usage limit.","type":"invalid_request_error","param":null,"code":"subscription_sharing_usage_limit_exceeded"}}`
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	auth := &Auth{
		ID:       "codex-siwc-local-window.json",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{"type": "codex", "use_siwc": true},
	}
	successRes := Result{
		AuthID:            auth.ID,
		Provider:          "codex",
		Model:             "gpt-6.3-astra",
		Success:           true,
		CompletedResponse: true,
	}
	limitRes := Result{
		AuthID:          auth.ID,
		Provider:        "codex",
		Model:           "gpt-6.3-astra",
		CredentialScope: true,
		Error:           &Error{HTTPStatus: http.StatusTooManyRequests, Message: body},
	}

	// SkipQuotaObservation (e.g. count_tokens) must not start the 5h window.
	skipRes := successRes
	skipRes.SkipQuotaObservation = true
	ApplyCredentialResult(auth, skipRes, base.Add(-10*time.Minute), CredentialResultPolicy{})
	if !auth.siwcUsageWindowStart.IsZero() {
		t.Fatalf("SkipQuotaObservation unexpectedly started window: %v", auth.siwcUsageWindowStart)
	}

	// First real request starts the 5-hour rolling window at base.
	ApplyCredentialResult(auth, successRes, base, CredentialResultPolicy{})
	if !auth.siwcUsageWindowStart.Equal(base) {
		t.Fatalf("siwcUsageWindowStart = %v, want %v", auth.siwcUsageWindowStart, base)
	}

	// Subsequent request inside the 5h window keeps the original window start.
	ApplyCredentialResult(auth, successRes, base.Add(time.Hour), CredentialResultPolicy{})
	if !auth.siwcUsageWindowStart.Equal(base) {
		t.Fatalf("siwcUsageWindowStart shifted to %v, want preserved %v", auth.siwcUsageWindowStart, base)
	}

	// Hitting usage limit 2h30m into the window cools down directly to base+5h (remaining 2h30m).
	hitAt := base.Add(2*time.Hour + 30*time.Minute)
	wantEnd := base.Add(siwcUsageWindowDuration)
	ApplyCredentialResult(auth, limitRes, hitAt, CredentialResultPolicy{})
	if !auth.Quota.NextRecoverAt.Equal(wantEnd) {
		t.Fatalf("NextRecoverAt = %v, want %v", auth.Quota.NextRecoverAt, wantEnd)
	}
	if auth.Quota.BackoffLevel != 0 {
		t.Fatalf("BackoffLevel = %d, want 0 while using local 5h window", auth.Quota.BackoffLevel)
	}

	// Concurrent burst failure while cooldown is open reuses base+5h without escalating.
	ApplyCredentialResult(auth, limitRes, hitAt.Add(5*time.Minute), CredentialResultPolicy{})
	if !auth.Quota.NextRecoverAt.Equal(wantEnd) || auth.Quota.BackoffLevel != 0 {
		t.Fatalf("burst failure mutated window: recover=%v level=%d", auth.Quota.NextRecoverAt, auth.Quota.BackoffLevel)
	}

	// Once base+5h expires, a persistent limit error (e.g. weekly limit) falls back to the ladder.
	afterWindow := wantEnd.Add(time.Minute)
	ApplyCredentialResult(auth, limitRes, afterWindow, CredentialResultPolicy{})
	if got := auth.Quota.NextRecoverAt.Sub(afterWindow); got != 30*time.Minute {
		t.Fatalf("post-window fallback delay = %v, want 30m", got)
	}
	if auth.Quota.BackoffLevel != 1 {
		t.Fatalf("post-window fallback BackoffLevel = %d, want 1", auth.Quota.BackoffLevel)
	}

	// A new success after recovery starts a fresh 5-hour window.
	newStart := base.Add(12 * time.Hour)
	ApplyCredentialResult(auth, successRes, newStart, CredentialResultPolicy{})
	if !auth.siwcUsageWindowStart.Equal(newStart) {
		t.Fatalf("new window start = %v, want %v", auth.siwcUsageWindowStart, newStart)
	}
	ApplyCredentialResult(auth, limitRes, newStart.Add(time.Hour), CredentialResultPolicy{})
	if want := newStart.Add(siwcUsageWindowDuration); !auth.Quota.NextRecoverAt.Equal(want) {
		t.Fatalf("second window NextRecoverAt = %v, want %v", auth.Quota.NextRecoverAt, want)
	}

	t.Run("near-boundary remaining cooldown clamps to minQuotaCooldownFloor", func(t *testing.T) {
		a := &Auth{
			ID:       "codex-siwc-floor.json",
			Provider: "codex",
			Status:   StatusActive,
			Metadata: map[string]any{"type": "codex", "use_siwc": true},
		}
		ApplyCredentialResult(a, Result{AuthID: a.ID, Provider: "codex", Model: "gpt-6.3-astra", Success: true}, base, CredentialResultPolicy{})
		nearEnd := base.Add(siwcUsageWindowDuration - 5*time.Second)
		lr := limitRes
		lr.AuthID = a.ID
		ApplyCredentialResult(a, lr, nearEnd, CredentialResultPolicy{})
		if got := a.Quota.NextRecoverAt.Sub(nearEnd); got != minQuotaCooldownFloor {
			t.Fatalf("clamped cooldown = %v, want %v", got, minQuotaCooldownFloor)
		}
	})

	t.Run("non-SIWC codex auth does not record local SIWC window", func(t *testing.T) {
		a := &Auth{
			ID:       "codex-standard.json",
			Provider: "codex",
			Status:   StatusActive,
			Metadata: map[string]any{"type": "codex"},
		}
		ApplyCredentialResult(a, Result{AuthID: a.ID, Provider: "codex", Model: "gpt-6.3-astra", Success: true}, base, CredentialResultPolicy{})
		if !a.siwcUsageWindowStart.IsZero() {
			t.Fatalf("non-SIWC auth recorded siwcUsageWindowStart = %v", a.siwcUsageWindowStart)
		}
	})
}

func TestSubscriptionSharingLocalWindowPersistedAcrossRestart(t *testing.T) {
	const body = `{"error":{"message":"The ChatGPT user has reached their Subscription Sharing usage limit.","type":"invalid_request_error","param":null,"code":"subscription_sharing_usage_limit_exceeded"}}`
	dbPath := filepath.Join(t.TempDir(), "kv.db")
	if errCfg := kvstore.ConfigureLocal(true, dbPath); errCfg != nil {
		t.Fatalf("kvstore.ConfigureLocal() error = %v", errCfg)
	}
	t.Cleanup(func() { _ = kvstore.ShutdownLocal() })

	ctx := context.Background()
	authID := "codex-siwc-persist-window.json"
	mkAuth := func() *Auth {
		return &Auth{
			ID:       authID,
			Provider: "codex",
			Status:   StatusActive,
			Metadata: map[string]any{
				"type":     "codex",
				"use_siwc": true,
				"siwc": map[string]any{
					"access_token":  "siwc-access-1",
					"refresh_token": "siwc-refresh-1",
				},
			},
		}
	}

	m1 := NewManager(nil, nil, nil)
	if _, errReg := m1.Register(ctx, mkAuth()); errReg != nil {
		t.Fatalf("m1.Register() error = %v", errReg)
	}
	m1.MarkResult(ctx, Result{
		AuthID:            authID,
		Provider:          "codex",
		Model:             "gpt-6.3-astra",
		Success:           true,
		CompletedResponse: true,
	})
	live1, ok1 := m1.GetByID(authID)
	if !ok1 || live1.siwcUsageWindowStart.IsZero() {
		t.Fatalf("expected siwcUsageWindowStart to be recorded on m1, got %+v", live1)
	}
	recordedStart := live1.siwcUsageWindowStart

	// Token refresh must preserve siwcUsageWindowStart in memory.
	refreshed := mkAuth()
	refreshed.Metadata["siwc"].(map[string]any)["access_token"] = "siwc-access-2"
	if _, errUpd := m1.Update(ctx, refreshed); errUpd != nil {
		t.Fatalf("m1.Update() error = %v", errUpd)
	}
	afterRefresh, _ := m1.GetByID(authID)
	if !afterRefresh.siwcUsageWindowStart.Equal(recordedStart) {
		t.Fatalf("after refresh siwcUsageWindowStart = %v, want %v", afterRefresh.siwcUsageWindowStart, recordedStart)
	}

	// Simulate process restart with a fresh Manager and zero in-memory window start.
	m2 := NewManager(nil, nil, nil)
	if _, errReg := m2.Register(ctx, mkAuth()); errReg != nil {
		t.Fatalf("m2.Register() error = %v", errReg)
	}
	m2.MarkResult(ctx, Result{
		AuthID:          authID,
		Provider:        "codex",
		Model:           "gpt-6.3-astra",
		CredentialScope: true,
		Error:           &Error{HTTPStatus: http.StatusTooManyRequests, Message: body},
	})
	live2, ok2 := m2.GetByID(authID)
	if !ok2 {
		t.Fatalf("m2.GetByID() missing auth")
	}
	wantEnd := recordedStart.Add(siwcUsageWindowDuration).Round(0)
	if !live2.Quota.NextRecoverAt.Equal(wantEnd) {
		t.Fatalf("restarted manager NextRecoverAt = %v, want hydrated %v (diff=%v)", live2.Quota.NextRecoverAt, wantEnd, live2.Quota.NextRecoverAt.Sub(wantEnd))
	}
	if live2.Quota.BackoffLevel != 0 {
		t.Fatalf("restarted manager BackoffLevel = %d, want 0", live2.Quota.BackoffLevel)
	}
}

type siwcMultiTurnStreamExecutor struct {
	limitErr error
}

func (e *siwcMultiTurnStreamExecutor) Identifier() string { return "codex" }

func (e *siwcMultiTurnStreamExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *siwcMultiTurnStreamExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	ch := make(chan cliproxyexecutor.StreamChunk, 2)
	ch <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n")}
	ch <- cliproxyexecutor.StreamChunk{Err: e.limitErr}
	close(ch)
	return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
}

func (e *siwcMultiTurnStreamExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (e *siwcMultiTurnStreamExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *siwcMultiTurnStreamExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestSubscriptionSharingLocalWindowMultiTurnStream(t *testing.T) {
	const body = `{"error":{"message":"The ChatGPT user has reached their Subscription Sharing usage limit.","type":"invalid_request_error","param":null,"code":"subscription_sharing_usage_limit_exceeded"}}`
	ctx := context.Background()
	authID := "codex-siwc-multiturn-stream.json"
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.RegisterExecutor(&siwcMultiTurnStreamExecutor{
		limitErr: &Error{HTTPStatus: http.StatusTooManyRequests, Message: body},
	})
	registerTestCodexModels(t, authID)
	if _, errReg := manager.Register(ctx, &Auth{
		ID:       authID,
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":     "codex",
			"use_siwc": true,
			"siwc": map[string]any{
				"access_token": "siwc-access-1",
				"expired":      future,
				"expires_at":   future,
			},
		},
	}); errReg != nil {
		t.Fatalf("Register() error = %v", errReg)
	}

	stream, errExec := manager.ExecuteStream(ctx, []string{"codex"}, cliproxyexecutor.Request{
		Model:   "gpt-5.4",
		Payload: []byte(`{"model":"gpt-5.4"}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("codex"),
	})
	if errExec != nil {
		t.Fatalf("ExecuteStream() error = %v", errExec)
	}
	var sawErr error
	for chunk := range stream.Chunks {
		if chunk.Err != nil {
			sawErr = chunk.Err
		}
	}
	if sawErr == nil {
		t.Fatalf("expected mid-stream limit error")
	}

	live, ok := manager.GetByID(authID)
	if !ok {
		t.Fatalf("GetByID() missing auth")
	}
	if live.siwcUsageWindowStart.IsZero() {
		t.Fatalf("expected turn 1 completion to record siwcUsageWindowStart before mid-stream failure")
	}
	wantEnd := live.siwcUsageWindowStart.Add(siwcUsageWindowDuration).Round(0)
	if !live.Quota.NextRecoverAt.Equal(wantEnd) {
		t.Fatalf("mid-stream limit NextRecoverAt = %v, want %v", live.Quota.NextRecoverAt, wantEnd)
	}
}
