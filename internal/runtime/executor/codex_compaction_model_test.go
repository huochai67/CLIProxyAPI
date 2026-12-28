package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestCodexExecutorCompactionModelOverride_CompactEndpoint(t *testing.T) {
	cases := []struct {
		name            string
		compactionModel string
		payloadConfig   config.PayloadConfig
		reqModel        string
		wantModel       string
		wantTemp        float64
		wantTempExists  bool
	}{
		{
			name:            "empty keeps requested model",
			compactionModel: "",
			reqModel:        "gpt-5.4",
			wantModel:       "gpt-5.4",
		},
		{
			name:            "whitespace keeps requested model",
			compactionModel: "   ",
			reqModel:        "gpt-5.4",
			wantModel:       "gpt-5.4",
		},
		{
			name:            "configured model overrides compact request",
			compactionModel: "gpt-5.4-mini",
			reqModel:        "gpt-5.4",
			wantModel:       "gpt-5.4-mini",
		},
		{
			name:            "configured model with thinking suffix strips suffix in body",
			compactionModel: "gpt-5.4-mini(low)",
			reqModel:        "gpt-5.4(high)",
			wantModel:       "gpt-5.4-mini",
		},
		{
			name:            "payload override remains final barrier over compaction model",
			compactionModel: "gpt-5.4-mini",
			reqModel:        "gpt-5.4",
			payloadConfig: config.PayloadConfig{
				Override: []config.PayloadRule{
					{
						Models: []config.PayloadModelRule{{Name: "gpt-5.4-mini", Protocol: "openai-response"}},
						Params: map[string]any{
							"model":       "gpt-5.4-nano",
							"temperature": 0.15,
						},
					},
				},
			},
			wantModel:      "gpt-5.4-nano",
			wantTemp:       0.15,
			wantTempExists: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody []byte
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				gotBody = body
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"resp_cmp_1","object":"response.compaction","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`))
			}))
			defer server.Close()

			cfg := &config.Config{
				Codex:   config.CodexConfig{CompactionModel: tc.compactionModel},
				Payload: tc.payloadConfig,
			}
			exec := NewCodexExecutor(cfg)
			auth := &cliproxyauth.Auth{
				ID:       "codex-compact-model-test",
				Provider: "codex",
				Attributes: map[string]string{
					"base_url": server.URL,
					"api_key":  "test-key",
				},
			}
			_, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
				Model:   tc.reqModel,
				Payload: []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"history"}]}`),
			}, cliproxyexecutor.Options{
				SourceFormat: sdktranslator.FromString("openai-response"),
				Alt:          "responses/compact",
			})
			if err != nil {
				t.Fatalf("Execute error: %v", err)
			}
			if got := ojson.GetBytes(gotBody, "model").String(); got != tc.wantModel {
				t.Fatalf("upstream model = %q, want %q; body=%s", got, tc.wantModel, gotBody)
			}
			temp := ojson.GetBytes(gotBody, "temperature")
			if tc.wantTempExists {
				if !temp.Exists() || temp.Float() != tc.wantTemp {
					t.Fatalf("temperature = %v (exists=%v), want %v; body=%s", temp.Float(), temp.Exists(), tc.wantTemp, gotBody)
				}
			}
		})
	}
}

func TestCodexExecutorCompactionModelOverride_CompactionTriggerHTTPAndStream(t *testing.T) {
	sseBody := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"model\":\"gpt-5.4-mini\",\"output\":[{\"type\":\"compaction\",\"encrypted_content\":\"enc_1\"}],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
	triggerPayload := []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"history"},{"type":"compaction_trigger"}]}`)
	normalPayload := []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"hello"}]}`)

	cases := []struct {
		name            string
		compactionModel string
		payload         []byte
		payloadConfig   config.PayloadConfig
		wantModel       string
		wantCustomField string
	}{
		{
			name:            "empty keeps requested model on compaction_trigger",
			compactionModel: "",
			payload:         triggerPayload,
			wantModel:       "gpt-5.4",
		},
		{
			name:            "configured model overrides compaction_trigger",
			compactionModel: "gpt-5.4-mini",
			payload:         triggerPayload,
			wantModel:       "gpt-5.4-mini",
		},
		{
			name:            "normal request keeps requested model when compaction-model is set",
			compactionModel: "gpt-5.4-mini",
			payload:         normalPayload,
			wantModel:       "gpt-5.4",
		},
		{
			name:            "payload override and filter run after compaction-model substitution",
			compactionModel: "gpt-5.4-mini",
			payload:         triggerPayload,
			payloadConfig: config.PayloadConfig{
				Override: []config.PayloadRule{
					{
						Models: []config.PayloadModelRule{{Name: "gpt-5.4-mini", Protocol: "codex"}},
						Params: map[string]any{
							"model":        "gpt-5.4-nano",
							"custom_trace": "kept",
						},
					},
				},
				Filter: []config.PayloadFilterRule{
					{
						Models: []config.PayloadModelRule{{Name: "gpt-5.4-mini", Protocol: "codex"}},
						Params: []string{"instructions"},
					},
				},
			},
			wantModel:       "gpt-5.4-nano",
			wantCustomField: "kept",
		},
	}

	for _, tc := range cases {
		for _, stream := range []bool{false, true} {
			mode := "nonstream"
			if stream {
				mode = "stream"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				var gotBody []byte
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					gotBody = body
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte(sseBody))
				}))
				defer server.Close()

				cfg := &config.Config{
					Codex:   config.CodexConfig{CompactionModel: tc.compactionModel},
					Payload: tc.payloadConfig,
				}
				exec := NewCodexExecutor(cfg)
				auth := &cliproxyauth.Auth{
					ID:       "codex-trigger-model-test",
					Provider: "codex",
					Attributes: map[string]string{
						"base_url": server.URL,
						"api_key":  "test-key",
					},
				}
				req := cliproxyexecutor.Request{
					Model:   "gpt-5.4",
					Payload: tc.payload,
				}
				opts := cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FromString("openai-response"),
					Stream:       stream,
				}
				if stream {
					res, err := exec.ExecuteStream(context.Background(), auth, req, opts)
					if err != nil {
						t.Fatalf("ExecuteStream error: %v", err)
					}
					for range res.Chunks {
					}
				} else {
					if _, err := exec.Execute(context.Background(), auth, req, opts); err != nil {
						t.Fatalf("Execute error: %v", err)
					}
				}

				if got := ojson.GetBytes(gotBody, "model").String(); got != tc.wantModel {
					t.Fatalf("upstream model = %q, want %q; body=%s", got, tc.wantModel, gotBody)
				}
				if tc.wantCustomField != "" {
					if got := ojson.GetBytes(gotBody, "custom_trace").String(); got != tc.wantCustomField {
						t.Fatalf("custom_trace = %q, want %q; body=%s", got, tc.wantCustomField, gotBody)
					}
					if ojson.GetBytes(gotBody, "instructions").Exists() {
						t.Fatalf("expected payload filter to remove instructions; body=%s", gotBody)
					}
				}
			})
		}
	}
}

func TestCodexWebsocketsExecutorCompactionModelOverride(t *testing.T) {
	triggerPayload := []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"history"},{"type":"compaction_trigger"}]}`)
	normalPayload := []byte(`{"model":"gpt-5.4","input":[{"type":"message","role":"user","content":"hello"}]}`)

	t.Run("prepareCodexWebsocketStream", func(t *testing.T) {
		cases := []struct {
			name            string
			compactionModel string
			payload         []byte
			payloadConfig   config.PayloadConfig
			wantModel       string
			wantFiltered    bool
		}{
			{
				name:            "empty keeps requested model",
				compactionModel: "",
				payload:         triggerPayload,
				wantModel:       "gpt-5.4",
			},
			{
				name:            "overrides compaction_trigger",
				compactionModel: "gpt-5.4-mini",
				payload:         triggerPayload,
				wantModel:       "gpt-5.4-mini",
			},
			{
				name:            "keeps requested model on normal request",
				compactionModel: "gpt-5.4-mini",
				payload:         normalPayload,
				wantModel:       "gpt-5.4",
			},
			{
				name:            "payload override and filter remain final",
				compactionModel: "gpt-5.4-mini",
				payload:         triggerPayload,
				payloadConfig: config.PayloadConfig{
					Override: []config.PayloadRule{
						{
							Models: []config.PayloadModelRule{{Name: "gpt-5.4-mini", Protocol: "codex"}},
							Params: map[string]any{"model": "gpt-5.4-nano"},
						},
					},
					Filter: []config.PayloadFilterRule{
						{
							Models: []config.PayloadModelRule{{Name: "gpt-5.4-mini", Protocol: "codex"}},
							Params: []string{"instructions"},
						},
					},
				},
				wantModel:    "gpt-5.4-nano",
				wantFiltered: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &config.Config{
					Codex:   config.CodexConfig{CompactionModel: tc.compactionModel},
					Payload: tc.payloadConfig,
				}
				wsExec := NewCodexWebsocketsExecutor(cfg)
				auth := &cliproxyauth.Auth{
					ID:       "codex-ws-compact-model",
					Provider: "codex",
					Attributes: map[string]string{
						"base_url": "https://example.invalid",
						"api_key":  "test-key",
					},
				}
				prepared, err := wsExec.prepareCodexWebsocketStream(context.Background(), auth, cliproxyexecutor.Request{
					Model:   "gpt-5.4",
					Payload: tc.payload,
				}, cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FromString("openai-response"),
				})
				if err != nil {
					t.Fatalf("prepareCodexWebsocketStream error: %v", err)
				}
				if got := ojson.GetBytes(prepared.clientBody, "model").String(); got != tc.wantModel {
					t.Fatalf("prepared model = %q, want %q; body=%s", got, tc.wantModel, prepared.clientBody)
				}
				if prepared.upstreamModel != tc.wantModel {
					t.Fatalf("prepared.upstreamModel = %q, want %q", prepared.upstreamModel, tc.wantModel)
				}
				if tc.wantFiltered && ojson.GetBytes(prepared.clientBody, "instructions").Exists() {
					t.Fatalf("expected payload filter to remove instructions; body=%s", prepared.clientBody)
				}
			})
		}
	})

	t.Run("Execute over websocket", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		var gotFrame []byte
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, errUpgrade := upgrader.Upgrade(w, r, nil)
			if errUpgrade != nil {
				return
			}
			defer func() {
				_ = conn.Close()
			}()
			_, msg, errRead := conn.ReadMessage()
			if errRead != nil {
				return
			}
			gotFrame = append([]byte(nil), msg...)
			_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_ws_1","status":"completed","model":"gpt-5.4-mini","output":[{"type":"compaction","encrypted_content":"enc_ws_1"}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}`))
		}))
		defer server.Close()

		cfg := &config.Config{
			Codex: config.CodexConfig{CompactionModel: "gpt-5.4-mini"},
		}
		wsExec := NewCodexWebsocketsExecutor(cfg)
		auth := &cliproxyauth.Auth{
			ID:       "codex-ws-exec-compact-model",
			Provider: "codex",
			Attributes: map[string]string{
				"base_url": server.URL,
				"api_key":  "test-key",
			},
		}
		if _, err := wsExec.Execute(context.Background(), auth, cliproxyexecutor.Request{
			Model:   "gpt-5.4",
			Payload: triggerPayload,
		}, cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FromString("openai-response"),
		}); err != nil {
			t.Fatalf("Execute error: %v", err)
		}
		if got := ojson.GetBytes(gotFrame, "model").String(); got != "gpt-5.4-mini" {
			t.Fatalf("ws frame model = %q, want gpt-5.4-mini; frame=%s", got, gotFrame)
		}
	})
}
