package openai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func newSIWCCompactionTestAuths(siwcID, outerID string, outerWebsockets bool) (*coreauth.Auth, *coreauth.Auth) {
	siwcAuth := &coreauth.Auth{
		ID:       siwcID,
		Provider: "codex",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"priority":   "15",
			"websockets": "true",
			"use_siwc":   "true",
		},
		Metadata: map[string]any{
			"type":              "codex",
			"siwc_access_token": "siwc-token-only",
		},
	}
	outerWS := "false"
	if outerWebsockets {
		outerWS = "true"
	}
	outerAuth := &coreauth.Auth{
		ID:       outerID,
		Provider: "codex",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"priority":   "-15",
			"websockets": outerWS,
			"api_key":    "sk-codex-outer-relay",
		},
		Metadata: map[string]any{
			"type": "codex",
		},
	}
	return siwcAuth, outerAuth
}

func TestResponsesWebsocketCodexCompactionHTTPFallbackDoesNotPinOrRebindSIWC(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		model     = "gpt-5.4-siwc-ws-compact-http"
		sessionID = "sess-siwc-ws-compact-http"
	)

	executor := &websocketProviderCaptureExecutor{
		provider: "codex",
		websocketCaptureExecutor: websocketCaptureExecutor{
			responses: [][]byte{
				[]byte(`{"type":"response.completed","response":{"id":"resp-1","output":[{"type":"message","role":"assistant","id":"asst-1"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-2","output":[{"type":"compaction","id":"cmp-1","encrypted_content":"opaque-1"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-3","output":[{"type":"message","role":"assistant","id":"asst-3"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-4","output":[{"type":"message","role":"assistant","id":"asst-4"}]}}`),
			},
		},
	}

	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.FillFirstSelector{},
		TTL:      time.Hour,
		RebindOn: coreauth.SessionAffinityRebindOnAny,
	})
	t.Cleanup(selector.Stop)

	manager := coreauth.NewManager(nil, selector, nil)
	manager.RegisterExecutor(executor)

	siwcAuth, relayAuth := newSIWCCompactionTestAuths("codex-siwc-primary-http", "codex:apikey:relay-http", false)
	for _, auth := range []*coreauth.Auth{siwcAuth, relayAuth} {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register auth %s: %v", auth.ID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
		authID := auth.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
	}

	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager))
	router := gin.New()
	router.GET("/v1/responses/ws", h.ResponsesWebsocket)
	server := httptest.NewServer(router)
	defer server.Close()

	headers := http.Header{
		"Session-Id": []string{sessionID},
	}
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses/ws"

	// Socket 1: normal turn binds session affinity to the high-priority SIWC credential.
	conn1, _, errDial1 := websocket.DefaultDialer.Dial(wsURL, headers)
	if errDial1 != nil {
		t.Fatalf("dial socket 1: %v", errDial1)
	}
	if errWrite := conn1.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"`+model+`","input":[{"type":"message","role":"user","id":"user-1"}]}`)); errWrite != nil {
		t.Fatalf("write turn 1: %v", errWrite)
	}
	if _, _, errRead := conn1.ReadMessage(); errRead != nil {
		t.Fatalf("read turn 1: %v", errRead)
	}
	_ = conn1.Close()

	// Socket 2 (fresh WS with the same Session-Id):
	// Turn 2: compaction_trigger -> offloaded to low-priority HTTP relay without rebinding.
	// Turn 3: replay compacted transcript -> MUST return to SIWC and bypass stale merge.
	// Turn 4: follow-up turn -> MUST stay on SIWC.
	conn2, _, errDial2 := websocket.DefaultDialer.Dial(wsURL, headers)
	if errDial2 != nil {
		t.Fatalf("dial socket 2: %v", errDial2)
	}
	defer func() { _ = conn2.Close() }()

	socket2Requests := []string{
		`{"type":"response.create","model":"` + model + `","input":[{"type":"message","role":"user","id":"user-1"},{"type":"compaction_trigger"}]}`,
		`{"type":"response.create","model":"` + model + `","input":[{"type":"compaction","id":"cmp-1","encrypted_content":"opaque-1"},{"type":"message","role":"user","id":"user-3"}]}`,
		`{"type":"response.create","model":"` + model + `","input":[{"type":"message","role":"user","id":"user-4"}]}`,
	}
	for i, req := range socket2Requests {
		if errWrite := conn2.WriteMessage(websocket.TextMessage, []byte(req)); errWrite != nil {
			t.Fatalf("write socket 2 turn %d: %v", i+2, errWrite)
		}
		if _, _, errRead := conn2.ReadMessage(); errRead != nil {
			t.Fatalf("read socket 2 turn %d: %v", i+2, errRead)
		}
	}

	wantAuthIDs := []string{siwcAuth.ID, relayAuth.ID, siwcAuth.ID, siwcAuth.ID}
	if len(executor.authIDs) != len(wantAuthIDs) {
		t.Fatalf("authIDs = %v, want %v", executor.authIDs, wantAuthIDs)
	}
	for i, want := range wantAuthIDs {
		if executor.authIDs[i] != want {
			t.Fatalf("turn %d auth = %q, want %q (all=%v)", i+1, executor.authIDs[i], want, executor.authIDs)
		}
	}

	// Verify turn 3 bypassed stale merge and sent exactly [cmp-1, user-3].
	turn3Input := ojson.GetBytesNoCopy(executor.payloads[2], "input").Array()
	wantIDs := []string{"cmp-1", "user-3"}
	if len(turn3Input) != len(wantIDs) {
		t.Fatalf("turn 3 input len = %d, want %d: %s", len(turn3Input), len(wantIDs), executor.payloads[2])
	}
	for i, wantID := range wantIDs {
		if gotID := turn3Input[i].Get("id").String(); gotID != wantID {
			t.Fatalf("turn 3 input[%d].id = %q, want %q: %s", i, gotID, wantID, executor.payloads[2])
		}
	}
}

func TestResponsesWebsocketCodexCompactionOnSameSocketOffloadsAndReturnsToSIWC(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		model     = "gpt-5.4-siwc-ws-compact-same"
		sessionID = "sess-siwc-ws-compact-same"
	)

	executor := &websocketProviderCaptureExecutor{
		provider: "codex",
		websocketCaptureExecutor: websocketCaptureExecutor{
			responses: [][]byte{
				[]byte(`{"type":"response.completed","response":{"id":"resp-1","output":[{"type":"message","role":"assistant","id":"asst-1"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-2","output":[{"type":"compaction","id":"cmp-same-1","encrypted_content":"opaque-same"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-3","output":[{"type":"message","role":"assistant","id":"asst-3"}]}}`),
			},
		},
	}

	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.FillFirstSelector{},
		TTL:      time.Hour,
		RebindOn: coreauth.SessionAffinityRebindOnAny,
	})
	t.Cleanup(selector.Stop)

	manager := coreauth.NewManager(nil, selector, nil)
	manager.RegisterExecutor(executor)

	siwcAuth, relayAuth := newSIWCCompactionTestAuths("codex-siwc-primary-same", "codex:apikey:relay-same", false)
	for _, auth := range []*coreauth.Auth{siwcAuth, relayAuth} {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register auth %s: %v", auth.ID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
		authID := auth.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
	}

	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager))
	router := gin.New()
	router.GET("/v1/responses/ws", h.ResponsesWebsocket)
	server := httptest.NewServer(router)
	defer server.Close()

	headers := http.Header{
		"Session-Id": []string{sessionID},
	}
	conn, _, errDial := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses/ws", headers)
	if errDial != nil {
		t.Fatalf("dial websocket: %v", errDial)
	}
	defer func() { _ = conn.Close() }()

	requests := []string{
		`{"type":"response.create","model":"` + model + `","input":[{"type":"message","role":"user","id":"user-1"}]}`,
		`{"type":"response.create","model":"` + model + `","input":[{"type":"message","role":"user","id":"user-1"},{"type":"compaction_trigger"}]}`,
		`{"type":"response.create","model":"` + model + `","input":[{"type":"compaction","id":"cmp-same-1","encrypted_content":"opaque-same"},{"type":"message","role":"user","id":"user-3"}]}`,
	}
	for i, req := range requests {
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(req)); errWrite != nil {
			t.Fatalf("write turn %d: %v", i+1, errWrite)
		}
		if _, _, errRead := conn.ReadMessage(); errRead != nil {
			t.Fatalf("read turn %d: %v", i+1, errRead)
		}
	}

	wantAuthIDs := []string{siwcAuth.ID, relayAuth.ID, siwcAuth.ID}
	if len(executor.authIDs) != len(wantAuthIDs) {
		t.Fatalf("authIDs = %v, want %v", executor.authIDs, wantAuthIDs)
	}
	for i, want := range wantAuthIDs {
		if executor.authIDs[i] != want {
			t.Fatalf("turn %d auth = %q, want %q (all=%v)", i+1, executor.authIDs[i], want, executor.authIDs)
		}
	}

	turn3Input := ojson.GetBytesNoCopy(executor.payloads[2], "input").Array()
	wantIDs := []string{"cmp-same-1", "user-3"}
	if len(turn3Input) != len(wantIDs) {
		t.Fatalf("turn 3 input len = %d, want %d: %s", len(turn3Input), len(wantIDs), executor.payloads[2])
	}
	for i, wantID := range wantIDs {
		if gotID := turn3Input[i].Get("id").String(); gotID != wantID {
			t.Fatalf("turn 3 input[%d].id = %q, want %q: %s", i, gotID, wantID, executor.payloads[2])
		}
	}
}

func TestResponsesWebsocketCodexCompactionWSFallbackDoesNotPinOverSIWC(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		model     = "gpt-5.4-siwc-ws-compact-outer-ws"
		sessionID = "sess-siwc-ws-compact-outer-ws"
	)

	executor := &websocketProviderCaptureExecutor{
		provider: "codex",
		websocketCaptureExecutor: websocketCaptureExecutor{
			responses: [][]byte{
				[]byte(`{"type":"response.completed","response":{"id":"resp-1","output":[{"type":"message","role":"assistant","id":"asst-1"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-2","output":[{"type":"compaction","id":"cmp-ws-1","encrypted_content":"opaque-ws"}]}}`),
				[]byte(`{"type":"response.completed","response":{"id":"resp-3","output":[{"type":"message","role":"assistant","id":"asst-3"}]}}`),
			},
		},
	}

	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.FillFirstSelector{},
		TTL:      time.Hour,
		RebindOn: coreauth.SessionAffinityRebindOnAny,
	})
	t.Cleanup(selector.Stop)

	manager := coreauth.NewManager(nil, selector, nil)
	manager.RegisterExecutor(executor)

	siwcAuth, outerWSAuth := newSIWCCompactionTestAuths("codex-siwc-primary-outerws", "codex-outer-ws", true)
	for _, auth := range []*coreauth.Auth{siwcAuth, outerWSAuth} {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register auth %s: %v", auth.ID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
		authID := auth.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
	}

	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager))
	router := gin.New()
	router.GET("/v1/responses/ws", h.ResponsesWebsocket)
	server := httptest.NewServer(router)
	defer server.Close()

	headers := http.Header{
		"Session-Id": []string{sessionID},
	}
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses/ws"

	// Socket 1: bind affinity to SIWC.
	conn1, _, errDial1 := websocket.DefaultDialer.Dial(wsURL, headers)
	if errDial1 != nil {
		t.Fatalf("dial socket 1: %v", errDial1)
	}
	if errWrite := conn1.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"`+model+`","input":[{"type":"message","role":"user","id":"user-1"}]}`)); errWrite != nil {
		t.Fatalf("write turn 1: %v", errWrite)
	}
	if _, _, errRead := conn1.ReadMessage(); errRead != nil {
		t.Fatalf("read turn 1: %v", errRead)
	}
	_ = conn1.Close()

	// Socket 2: compaction_trigger runs on outerWSAuth (websockets=true), next replay MUST still return to SIWC.
	conn2, _, errDial2 := websocket.DefaultDialer.Dial(wsURL, headers)
	if errDial2 != nil {
		t.Fatalf("dial socket 2: %v", errDial2)
	}
	defer func() { _ = conn2.Close() }()

	socket2Requests := []string{
		`{"type":"response.create","model":"` + model + `","input":[{"type":"message","role":"user","id":"user-1"},{"type":"compaction_trigger"}]}`,
		`{"type":"response.create","model":"` + model + `","input":[{"type":"compaction","id":"cmp-ws-1","encrypted_content":"opaque-ws"},{"type":"message","role":"user","id":"user-3"}]}`,
	}
	for i, req := range socket2Requests {
		if errWrite := conn2.WriteMessage(websocket.TextMessage, []byte(req)); errWrite != nil {
			t.Fatalf("write socket 2 turn %d: %v", i+2, errWrite)
		}
		if _, _, errRead := conn2.ReadMessage(); errRead != nil {
			t.Fatalf("read socket 2 turn %d: %v", i+2, errRead)
		}
	}

	wantAuthIDs := []string{siwcAuth.ID, outerWSAuth.ID, siwcAuth.ID}
	if len(executor.authIDs) != len(wantAuthIDs) {
		t.Fatalf("authIDs = %v, want %v", executor.authIDs, wantAuthIDs)
	}
	for i, want := range wantAuthIDs {
		if executor.authIDs[i] != want {
			t.Fatalf("turn %d auth = %q, want %q (all=%v)", i+1, executor.authIDs[i], want, executor.authIDs)
		}
	}
}
