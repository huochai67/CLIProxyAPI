package management

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func makeMgmtSIWCJWT(payloadJSON string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return header + "." + payload + ".sig"
}

type testSIWCLoginOAuth struct {
	calls    atomic.Int32
	proxyURL string
	idToken  string
}

func (s *testSIWCLoginOAuth) GenerateSIWCAuthURL(state, nonce, deviceID, redirect string, pkce *codex.PKCECodes) (string, error) {
	return codex.NewCodexAuth(nil).GenerateSIWCAuthURL(state, nonce, deviceID, redirect, pkce)
}

func (s *testSIWCLoginOAuth) GenerateSIWCReauthURL(clientID, state, nonce, deviceID, redirect string, pkce *codex.PKCECodes) (string, error) {
	return codex.NewCodexAuth(nil).GenerateSIWCReauthURL(clientID, state, nonce, deviceID, redirect, pkce)
}

func (s *testSIWCLoginOAuth) ExchangeSIWCCodeForTokens(ctx context.Context, code, clientID, redirect, deviceID string, pkce *codex.PKCECodes) (*codex.CodexSIWCTokenData, error) {
	s.calls.Add(1)
	return &codex.CodexSIWCTokenData{
		AccessToken:  "standalone-siwc-access",
		RefreshToken: "standalone-siwc-refresh",
		IDToken:      s.idToken,
		ClientID:     clientID,
		DeviceID:     deviceID,
		Expire:       "2035-01-01T00:00:00Z",
		ExpiresAt:    "2035-01-01T00:00:00Z",
		LastRefresh:  "2034-12-31T23:00:00Z",
	}, nil
}

func TestStartSIWCLoginAndCallbackV8(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newOAuthSessionStore(time.Minute)
	replaceOAuthSessionStoreForTest(t, store)

	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	manager := coreauth.NewManager(nil, nil, nil)
	manager.SetConfig(cfg)

	idToken := makeMgmtSIWCJWT(`{"email":"siwc-user@example.com","sub":"sub-siwc","https://api.openai.com/auth":{"chatgpt_account_id":"acct-siwc","chatgpt_plan_type":"plus"}}`)
	var capturedProxy string
	svc := &testSIWCLoginOAuth{idToken: idToken}
	h := &Handler{
		cfg:         cfg,
		authManager: manager,
		siwcOAuthFactory: func(_ *config.Config, proxyURL string) siwcOAuthService {
			capturedProxy = proxyURL
			svc.proxyURL = proxyURL
			return svc
		},
	}

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ConfigV8ContextKey, true)
		c.Next()
	})
	router.POST("/oauth/siwc/login", h.StartSIWCLogin)
	router.GET("/oauth/auth-url", h.StartOAuthV8)
	router.POST("/oauth/auth-url", h.StartOAuthV8)
	router.POST("/oauth/callback", h.PostOAuthCallbackV8)
	router.GET("/oauth/status", h.GetAuthStatus)
	router.DELETE("/oauth/session", h.CancelAuthSession)
	router.GET("/oauth/siwc/status", h.GetSIWCStatus)
	router.GET("/credentials", h.ListAuthFiles)

	// 1. Start standalone SIWC login with proxy_url.
	startResp := siwcRequest(t, router, http.MethodPost, "/oauth/siwc/login", map[string]any{
		"proxy_url": "http://127.0.0.1:7890",
	})
	if startResp.Code != http.StatusOK {
		t.Fatalf("start status = %d, body = %s", startResp.Code, startResp.Body.String())
	}
	state := ojson.GetBytes(startResp.Body.Bytes(), "state").String()
	flowType := ojson.GetBytes(startResp.Body.Bytes(), "flow").String()
	authURL := ojson.GetBytes(startResp.Body.Bytes(), "url").String()
	if state == "" || flowType != "siwc_login" || !strings.HasPrefix(authURL, codex.SIWCAuthorizeURL+"?") {
		t.Fatalf("unexpected start response: %s", startResp.Body.String())
	}
	if capturedProxy != "http://127.0.0.1:7890" {
		t.Fatalf("capturedProxy = %q, want http://127.0.0.1:7890", capturedProxy)
	}

	// 2. Submit callback with provider="codex-siwc" and redirect_url.
	cbURL := codex.SIWCRedirectURI + "?" + url.Values{
		"state":     {state},
		"code":      {"code-123"},
		"client_id": {"oaiapp_standalone_1"},
	}.Encode()
	cbResp := siwcRequest(t, router, http.MethodPost, "/oauth/callback", map[string]any{
		"provider":     "codex-siwc",
		"redirect_url": cbURL,
	})
	if cbResp.Code != http.StatusOK {
		t.Fatalf("callback status = %d, body = %s", cbResp.Code, cbResp.Body.String())
	}

	// 3. Poll status until completed.
	var finalStatus []byte
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		statusResp := siwcRequest(t, router, http.MethodGet, "/oauth/status?state="+url.QueryEscape(state), nil)
		finalStatus = statusResp.Body.Bytes()
		if ojson.GetBytes(finalStatus, "status").String() == "ok" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ojson.GetBytes(finalStatus, "status").String() != "ok" {
		t.Fatalf("expected status ok, got: %s", finalStatus)
	}
	authID := ojson.GetBytes(finalStatus, "auth_id").String()
	if !strings.HasPrefix(authID, "codex-siwc-") || !ojson.GetBytes(finalStatus, "saved").Bool() || !ojson.GetBytes(finalStatus, "adopted").Bool() {
		t.Fatalf("unexpected completion payload: %s", finalStatus)
	}

	// 4. Verify persisted file on disk has no outer tokens.
	diskBytes, errRead := os.ReadFile(filepath.Join(dir, authID))
	if errRead != nil {
		t.Fatalf("ReadFile error: %v", errRead)
	}
	if ojson.GetBytes(diskBytes, "access_token").Exists() ||
		!ojson.GetBytes(diskBytes, "use_siwc").Bool() ||
		ojson.GetBytes(diskBytes, "siwc.access_token").String() != "standalone-siwc-access" ||
		ojson.GetBytes(diskBytes, "email").String() != "siwc-user@example.com" ||
		ojson.GetBytes(diskBytes, "proxy_url").String() != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected persisted file: %s", diskBytes)
	}

	// 5. Verify SIWC status endpoint and v8 credentials listing.
	siwcStatusResp := siwcRequest(t, router, http.MethodGet, "/oauth/siwc/status?name="+url.QueryEscape(authID), nil)
	if siwcStatusResp.Code != http.StatusOK || ojson.GetBytes(siwcStatusResp.Body.Bytes(), "status").String() != "valid" {
		t.Fatalf("unexpected siwc status: code=%d body=%s", siwcStatusResp.Code, siwcStatusResp.Body.String())
	}
	listResp := siwcRequest(t, router, http.MethodGet, "/credentials", nil)
	if listResp.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", listResp.Code, listResp.Body.String())
	}
	if !strings.Contains(listResp.Body.String(), `"siwc_status":"valid"`) || !strings.Contains(listResp.Body.String(), `"siwc_bound":true`) {
		t.Fatalf("unexpected credentials list: %s", listResp.Body.String())
	}

	// 6. StartOAuthV8 with provider=codex-siwc and provider=siwc also starts siwc_login.
	for _, provider := range []string{"codex-siwc", "siwc"} {
		w := siwcRequest(t, router, http.MethodPost, "/oauth/auth-url", map[string]any{"provider": provider})
		if w.Code != http.StatusOK || ojson.GetBytes(w.Body.Bytes(), "flow").String() != "siwc_login" {
			t.Fatalf("StartOAuthV8(provider=%s) code=%d body=%s", provider, w.Code, w.Body.String())
		}
		cancelState := ojson.GetBytes(w.Body.Bytes(), "state").String()
		cancelResp := siwcRequest(t, router, http.MethodDelete, "/oauth/session?state="+url.QueryEscape(cancelState), nil)
		if cancelResp.Code != http.StatusOK || !ojson.GetBytes(cancelResp.Body.Bytes(), "cancelled").Bool() {
			t.Fatalf("cancel failed for %s: code=%d body=%s", provider, cancelResp.Code, cancelResp.Body.String())
		}
	}

	// 7. Rejects Home mode and query-string proxy_url.
	queryProxyResp := siwcRequest(t, router, http.MethodPost, "/oauth/siwc/login?proxy_url=http://127.0.0.1:7890", map[string]any{})
	if queryProxyResp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for query proxy_url, got %d", queryProxyResp.Code)
	}
	h.cfg.Home.Enabled = true
	homeResp := siwcRequest(t, router, http.MethodPost, "/oauth/siwc/login", map[string]any{})
	if homeResp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 in Home mode, got %d", homeResp.Code)
	}
}
