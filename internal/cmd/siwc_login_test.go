package cmd

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func makeSIWCLoginTestJWT(payloadJSON string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return header + "." + payload + ".sig"
}

func TestSaveStandaloneSIWCCredential(t *testing.T) {
	authDir := t.TempDir()
	cfg := &config.Config{AuthDir: authDir}
	idToken := makeSIWCLoginTestJWT(`{"email":"solo@example.com","https://api.openai.com/auth":{"chatgpt_account_id":"acct-1","chatgpt_plan_type":"plus"}}`)

	first := &codex.CodexSIWCTokenData{
		AccessToken:  "siwc-tok-1",
		RefreshToken: "siwc-ref-1",
		IDToken:      idToken,
		ClientID:     "oaiapp_solo_1",
		Scope:        codex.SIWCScope,
		Expire:       "2035-01-01T00:00:00Z",
		LastRefresh:  "2034-12-31T23:00:00Z",
		DeviceID:     "e61bbe28-07ef-466d-8e5d-a344f94ab305",
	}
	savedPath, errSave := SaveStandaloneSIWCCredential(cfg, first, "http://127.0.0.1:7890")
	if errSave != nil {
		t.Fatalf("SaveStandaloneSIWCCredential error: %v", errSave)
	}
	if !strings.HasPrefix(filepath.Base(savedPath), "codex-siwc-") {
		t.Fatalf("unexpected filename %q", savedPath)
	}

	raw, errRead := os.ReadFile(savedPath)
	if errRead != nil {
		t.Fatalf("ReadFile error: %v", errRead)
	}
	var parsed map[string]any
	if errUnmarshal := json.Unmarshal(raw, &parsed); errUnmarshal != nil {
		t.Fatalf("Unmarshal error: %v", errUnmarshal)
	}
	if parsed["type"] != "codex" || parsed["use_siwc"] != true || parsed["email"] != "solo@example.com" || parsed["plan_type"] != "plus" || parsed["proxy_url"] != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected saved credential: %#v", parsed)
	}
	if _, hasOuter := parsed["access_token"]; hasOuter {
		t.Fatalf("standalone SIWC file must not write outer access_token: %#v", parsed)
	}

	// Add a custom non-credential field on disk and verify a second standalone login preserves it.
	parsed["note"] = "keep-me"
	if errWrite := codex.WriteJSONFileAtomic(savedPath, parsed); errWrite != nil {
		t.Fatalf("WriteJSONFileAtomic error: %v", errWrite)
	}
	second := *first
	second.AccessToken = "siwc-tok-2"
	second.RefreshToken = "siwc-ref-2"
	savedPath2, errSave2 := SaveStandaloneSIWCCredential(cfg, &second, "")
	if errSave2 != nil {
		t.Fatalf("second SaveStandaloneSIWCCredential error: %v", errSave2)
	}
	if savedPath2 != savedPath {
		t.Fatalf("second path = %q, want %q", savedPath2, savedPath)
	}
	raw2, errRead2 := os.ReadFile(savedPath2)
	if errRead2 != nil {
		t.Fatalf("ReadFile second error: %v", errRead2)
	}
	if ojson.GetBytes(raw2, "note").String() != "keep-me" || ojson.GetBytes(raw2, "siwc.access_token").String() != "siwc-tok-2" || ojson.GetBytes(raw2, "proxy_url").String() != "http://127.0.0.1:7890" {
		t.Fatalf("re-login did not preserve non-credential fields or update SIWC: %s", raw2)
	}
}

func TestDoSIWCLoginEndToEnd(t *testing.T) {
	dir := t.TempDir()
	listener, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatal(errListen)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if errClose := listener.Close(); errClose != nil {
		t.Fatal(errClose)
	}

	idToken := makeSIWCLoginTestJWT(`{"email":"fresh@example.com","sub":"sub-fresh","https://api.openai.com/auth":{"chatgpt_account_id":"acct-fresh","chatgpt_plan_type":"pro"}}`)
	previousTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })
	http.DefaultTransport = siwcBindRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != codex.SIWCTokenURL {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("127.0.0.1"))}, nil
		}
		if errParse := req.ParseForm(); errParse != nil {
			return nil, errParse
		}
		if req.Form.Get("client_id") != "oaiapp_issued_fresh" {
			t.Errorf("client_id = %q, want oaiapp_issued_fresh", req.Form.Get("client_id"))
		}
		body := `{"access_token":"fresh-siwc-access","refresh_token":"fresh-siwc-refresh","id_token":"` + idToken + `","expires_in":3600,"scope":"openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	reader, writer, errPipe := os.Pipe()
	if errPipe != nil {
		t.Fatal(errPipe)
	}
	previousStdout := os.Stdout
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = previousStdout
		if errClose := reader.Close(); errClose != nil {
			t.Error(errClose)
		}
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if errClose := writer.Close(); errClose != nil {
				t.Error(errClose)
			}
		}()
		DoSIWCLogin(&config.Config{AuthDir: dir}, &LoginOptions{NoBrowser: true, CallbackPort: port})
	}()

	scanner := bufio.NewScanner(reader)
	foundURL := false
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, codex.SIWCAuthorizeURL+"?") {
			continue
		}
		foundURL = true
		authURL, errParse := url.Parse(line)
		if errParse != nil {
			t.Fatal(errParse)
		}
		query := authURL.Query()
		if query.Get("client_id") != codex.SIWCDynamicClientID || query.Get("code_challenge") == "" {
			t.Errorf("unexpected authorization query: %v", query)
		}
		callback := "http://127.0.0.1:" + strconv.Itoa(port) + codex.SIWCCallbackPath
		values := url.Values{"code": {"auth-code-1"}, "state": {query.Get("state")}, "client_id": {"oaiapp_issued_fresh"}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, callback+"?"+values.Encode(), nil)
		if errReq != nil {
			cancel()
			t.Fatal(errReq)
		}
		callbackClient := &http.Client{Transport: previousTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, errCB := callbackClient.Do(req)
		if errCB == nil {
			if errClose := resp.Body.Close(); errClose != nil {
				t.Error(errClose)
			}
		}
		cancel()
		if errCB != nil {
			t.Fatal(errCB)
		}
	}
	if errScan := scanner.Err(); errScan != nil {
		t.Fatal(errScan)
	}
	<-done
	if !foundURL {
		t.Fatal("authorization URL was not printed")
	}

	entries, errDir := os.ReadDir(dir)
	if errDir != nil {
		t.Fatal(errDir)
	}
	var savedFile string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "codex-siwc-") && strings.HasSuffix(entry.Name(), ".json") {
			savedFile = filepath.Join(dir, entry.Name())
			break
		}
	}
	if savedFile == "" {
		t.Fatalf("expected standalone codex-siwc-*.json file in %s, entries=%v", dir, entries)
	}
	raw, errRead := os.ReadFile(savedFile)
	if errRead != nil {
		t.Fatal(errRead)
	}
	if ojson.GetBytes(raw, "type").String() != "codex" || !ojson.GetBytes(raw, "use_siwc").Bool() ||
		ojson.GetBytes(raw, "email").String() != "fresh@example.com" ||
		ojson.GetBytes(raw, "plan_type").String() != "pro" ||
		ojson.GetBytes(raw, "siwc.access_token").String() != "fresh-siwc-access" ||
		ojson.GetBytes(raw, "siwc.client_id").String() != "oaiapp_issued_fresh" ||
		ojson.GetBytes(raw, "access_token").Exists() {
		t.Fatalf("unexpected saved standalone SIWC credential: %s", raw)
	}
}
