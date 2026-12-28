package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const codexSIWCAgentMessagePayload = `{
	"model": "gpt-6.3-astra",
	"prompt_cache_key": "siwc-agent-message-session",
	"input": [
		{
			"type": "agent_message",
			"id": "amsg_019f92ae-84fd-76f0-aa66-5a722dee382e",
			"author": "/root",
			"recipient": "/root/activities",
			"content": [
				{"type": "input_text", "text": "Message Type: NEW_TASK\nTask name: /root/activities\nSender: /root\nPayload:\n"},
				{"type": "encrypted_content", "encrypted_content": "inspect activities module"}
			],
			"internal_chat_message_metadata_passthrough": {"turn_id": "turn_1"}
		},
		{
			"type": "additional_tools",
			"role": "developer",
			"tools": [
				{
					"type": "namespace",
					"name": "collaboration",
					"tools": [
						{"type": "function", "name": "send_message", "parameters": {"type": "object", "properties": {"message": {"type": "string", "encrypted": true}}}}
					]
				}
			]
		}
	],
	"tools": [
		{
			"type": "namespace",
			"name": "collaboration",
			"tools": [
				{"type": "function", "name": "spawn_agent", "description": "Spawns an agent.", "parameters": {"type": "object", "properties": {"message": {"type": "string", "encrypted": true}}}}
			]
		}
	]
}`

func codexStandaloneSIWCTestAuth(baseURL string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{
		ID:         "codex-siwc-only-agent-message",
		Provider:   "codex",
		Attributes: map[string]string{"base_url": baseURL, "use_siwc": "true"},
		Metadata: map[string]any{
			"type":     "codex",
			"use_siwc": true,
			"siwc": map[string]any{
				"access_token": "siwc-tok-only",
				"client_id":    "oaiapp_test",
			},
		},
	}
}

func assertCodexSIWCAgentMessageRewritten(t *testing.T, body []byte) {
	t.Helper()
	item0 := ojson.GetBytes(body, "input.0")
	if gotType := item0.Get("type").String(); gotType != "message" {
		t.Fatalf("input.0.type = %q, want message; body=%s", gotType, body)
	}
	if gotRole := item0.Get("role").String(); gotRole != "user" {
		t.Fatalf("input.0.role = %q, want user; body=%s", gotRole, body)
	}
	if gotID := item0.Get("id").String(); !strings.HasPrefix(gotID, "msg_") {
		t.Fatalf("input.0.id = %q, want msg_ prefix; body=%s", gotID, body)
	}
	if item0.Get("author").Exists() || item0.Get("recipient").Exists() || item0.Get("internal_chat_message_metadata_passthrough").Exists() {
		t.Fatalf("non-standard agent_message metadata was not stripped: %s", item0.Raw)
	}
	part1 := item0.Get("content.1")
	if part1.Get("type").String() != "input_text" || part1.Get("text").String() != "inspect activities module" {
		t.Fatalf("input.0.content.1 = %s, want input_text with plaintext payload", part1.Raw)
	}
	if part1.Get("encrypted_content").Exists() {
		t.Fatalf("input.0.content.1 still contains encrypted_content: %s", part1.Raw)
	}
	if !ojson.GetBytes(body, "tools.0.tools.0.parameters.properties.message.encrypted").Bool() {
		t.Fatalf("reserved collaboration.spawn_agent schema must stay untouched when optimize-multi-agent-v2 is disabled: %s", body)
	}
	if !ojson.GetBytes(body, "input.1.tools.0.tools.0.parameters.properties.message.encrypted").Bool() {
		t.Fatalf("reserved collaboration.send_message schema must stay untouched when optimize-multi-agent-v2 is disabled: %s", body)
	}
}

func TestStripCodexSIWCUnsupportedFieldsRewritesAgentMessagePreservingReservedTools(t *testing.T) {
	got := stripCodexSIWCUnsupportedFields([]byte(codexSIWCAgentMessagePayload), false)
	assertCodexSIWCAgentMessageRewritten(t, got)
}

func TestCodexWebsocketsPrepareStreamUseSIWCRewritesAgentMessage(t *testing.T) {
	cfg := &config.Config{
		SDKConfig: config.SDKConfig{
			DisableImageGeneration: config.DisableImageGenerationAll,
			Client: config.ClientConfig{
				Codex: config.CodexClientConfig{OptimizeMultiAgentV2: false},
			},
		},
		Payload: config.PayloadConfig{
			Override: []config.PayloadRule{
				{
					Models: []config.PayloadModelRule{{Name: "gpt-6.3-astra", Protocol: "codex"}},
					Params: map[string]any{"metadata.siwc_barrier": "kept"},
				},
			},
		},
	}
	executor := NewCodexWebsocketsExecutor(cfg)
	prepared, err := executor.prepareCodexWebsocketStream(
		context.Background(),
		codexStandaloneSIWCTestAuth("http://127.0.0.1:1"),
		cliproxyexecutor.Request{
			Model:   "gpt-6.3-astra",
			Payload: []byte(codexSIWCAgentMessagePayload),
		},
		cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai-response"),
			Headers:      http.Header{"User-Agent": []string{"codex-tui/0.180.0 (Windows 10.0.26200; x86_64)"}},
		},
	)
	if err != nil {
		t.Fatalf("prepareCodexWebsocketStream error: %v", err)
	}
	assertCodexSIWCAgentMessageRewritten(t, prepared.clientBody)
	if got := ojson.GetBytes(prepared.clientBody, "metadata.siwc_barrier").String(); got != "kept" {
		t.Fatalf("payload override was not preserved as final barrier: got %q; body=%s", got, prepared.clientBody)
	}
}

func TestCodexExecutorExecuteStreamUseSIWCRewritesAgentMessage(t *testing.T) {
	captured := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		captured <- body
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"type":"response.completed","response":{"id":"resp_siwc_amsg","object":"response","status":"completed","model":"gpt-6.3-astra","output":[],"usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}` + "\n\n"))
	}))
	defer server.Close()

	executor := NewCodexExecutor(&config.Config{})
	result, err := executor.ExecuteStream(
		context.Background(),
		codexStandaloneSIWCTestAuth(server.URL),
		cliproxyexecutor.Request{
			Model:   "gpt-6.3-astra",
			Payload: []byte(codexSIWCAgentMessagePayload),
		},
		cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai-response"),
			Headers:      http.Header{"User-Agent": []string{"codex-tui/0.180.0 (Windows 10.0.26200; x86_64)"}},
		},
	)
	if err != nil {
		t.Fatalf("ExecuteStream error: %v", err)
	}
	for chunk := range result.Chunks {
		if chunk.Err != nil {
			t.Errorf("stream chunk error: %v", chunk.Err)
		}
	}
	assertCodexSIWCAgentMessageRewritten(t, <-captured)
}

func TestCodexDuplexSIWCSteerRewritesAgentMessage(t *testing.T) {
	captured := make(chan []byte, 1)
	serverDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(serverDone)
		conn, errUpgrade := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if errUpgrade != nil {
			t.Errorf("upgrade websocket: %v", errUpgrade)
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, _, errRead := conn.ReadMessage(); errRead != nil {
			t.Errorf("read initial create: %v", errRead)
			return
		}
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.created","response":{"id":"r1","output":[]}}`)); errWrite != nil {
			t.Errorf("write response.created: %v", errWrite)
			return
		}
		_, steer, errSteer := conn.ReadMessage()
		if errSteer != nil {
			t.Errorf("read steer: %v", errSteer)
			return
		}
		captured <- steer
		for _, event := range []string{
			`{"type":"response.steer.accepted","steer":{"id":"s1","previous_response_id":"r1"}}`,
			`{"type":"response.completed","response":{"id":"r1","output":[]}}`,
		} {
			if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(event)); errWrite != nil {
				t.Errorf("write event: %v", errWrite)
				return
			}
		}
		_, _, _ = conn.ReadMessage()
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	input := make(chan cliproxyexecutor.WebsocketInput, 1)
	ctx = cliproxyexecutor.WithWebsocketInput(cliproxyexecutor.WithDownstreamWebsocket(ctx), input)
	exec := NewCodexWebsocketsExecutor(&config.Config{Codex: config.CodexConfig{ResponseSteering: true}})
	exec.store = &codexWebsocketSessionStore{sessions: make(map[string]*codexWebsocketSession)}
	req := cliproxyexecutor.Request{
		Model:   "gpt-6.3-astra",
		Payload: []byte(`{"model":"gpt-6.3-astra","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}],"instructions":"Initial settings"}`),
	}
	opts := cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("codex"),
		Headers:      http.Header{"User-Agent": []string{"codex-tui/0.180.0 (Windows 10.0.26200; x86_64)"}},
		Metadata:     map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: "duplex-siwc-agent-message"},
	}
	result, err := exec.ExecuteStream(ctx, codexStandaloneSIWCTestAuth(server.URL), req, opts)
	if err != nil {
		t.Fatal(err)
	}

	completed := false
	for !completed {
		select {
		case chunk, ok := <-result.Chunks:
			if !ok {
				t.Fatal("stream ended before response.completed")
			}
			if chunk.Err != nil {
				t.Fatal(chunk.Err)
			}
			event := ojson.GetBytes(chunk.Payload, "type").String()
			id := ojson.GetBytes(chunk.Payload, "response.id").String()
			if event == "response.created" && id == "r1" {
				input <- cliproxyexecutor.WebsocketInput{Payload: []byte(`{"type":"response.steer","previous_response_id":"r1","input":[{"type":"agent_message","id":"amsg_steer_1","author":"/root/activities","recipient":"/root","content":[{"type":"encrypted_content","encrypted_content":"subagent done"}],"internal_chat_message_metadata_passthrough":{"turn_id":"t2"}}]}`)}
			}
			completed = event == "response.completed" && id == "r1"
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(input)
	cancel()
	<-serverDone

	steerBody := <-captured
	item0 := ojson.GetBytes(steerBody, "input.0")
	if gotType := item0.Get("type").String(); gotType != "message" {
		t.Fatalf("steer input.0.type = %q, want message; body=%s", gotType, steerBody)
	}
	if gotRole := item0.Get("role").String(); gotRole != "user" {
		t.Fatalf("steer input.0.role = %q, want user; body=%s", gotRole, steerBody)
	}
	if gotID := item0.Get("id").String(); !strings.HasPrefix(gotID, "msg_") {
		t.Fatalf("steer input.0.id = %q, want msg_ prefix; body=%s", gotID, steerBody)
	}
	if item0.Get("author").Exists() || item0.Get("recipient").Exists() || item0.Get("internal_chat_message_metadata_passthrough").Exists() {
		t.Fatalf("steer agent_message metadata was not stripped: %s", steerBody)
	}
	if gotType := item0.Get("content.0.type").String(); gotType != "input_text" {
		t.Fatalf("steer content.0.type = %q, want input_text; body=%s", gotType, steerBody)
	}
	if gotText := item0.Get("content.0.text").String(); gotText != "subagent done" {
		t.Fatalf("steer content.0.text = %q, want %q; body=%s", gotText, "subagent done", steerBody)
	}
}
