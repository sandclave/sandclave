package llm

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
)

func TestSandclaveAutoRouterAndEmbedDefaults(t *testing.T) {
	t.Run("SimplePromptRoutesToFastModel", func(t *testing.T) {
		var sentModel string
		var authHdr string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHdr = r.Header.Get("Authorization")
			var req struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentModel = req.Model
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2,\"total_tokens\":12}}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}))
		defer srv.Close()

		t.Setenv("SANDCLAVE_CLOUD_KEY", "af_cloud_test_secret")
		m := NewManager(map[string]config.Model{
			"auto": {Provider: "sandclave", Model: SandclaveAutoModel, BaseURL: srv.URL + "/v1"},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))

		rep, err := m.Chat(context.Background(), "auto", []Message{{Role: "user", Content: "hello"}}, Opts{})
		if err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if rep.Text != "hi" {
			t.Fatalf("rep.Text = %q, want hi", rep.Text)
		}
		if sentModel != SandclaveFastModel {
			t.Fatalf("sentModel = %q, want %q", sentModel, SandclaveFastModel)
		}
		if authHdr != "Bearer af_cloud_test_secret" {
			t.Fatalf("Authorization = %q, want env fallback key", authHdr)
		}
	})

	t.Run("ComplexToolAndLongContextRoutesToSmartModel", func(t *testing.T) {
		var sentModel string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentModel = req.Model
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"id\":\"c2\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"solved\"},\"finish_reason\":null}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"id\":\"c2\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2000,\"completion_tokens\":20,\"total_tokens\":2020}}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}))
		defer srv.Close()

		m := NewManager(map[string]config.Model{
			"auto": {Provider: "sandclave", Model: SandclaveAutoModel, BaseURL: srv.URL + "/v1", APIKey: "lit-key"},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))

		tools := make([]ToolDef, 4)
		for i := range tools {
			tools[i] = ToolDef{Name: "t", Description: "tool"}
		}
		_, err := m.Chat(context.Background(), "auto", []Message{{Role: "user", Content: strings.Repeat("x", 100)}}, Opts{Tools: tools})
		if err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if sentModel != SandclaveSmartModel {
			t.Fatalf("sentModel = %q, want %q", sentModel, SandclaveSmartModel)
		}
	})

	t.Run("BGEM3EmbeddingUsesSandclaveProvider", func(t *testing.T) {
		var sentModel string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentModel = req.Model
			vec := make([]float32, 1024)
			vec[0] = 0.25
			b, _ := json.Marshal(vec)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"object":"embedding","index":0,"embedding":`+string(b)+`}],"usage":{"prompt_tokens":4,"total_tokens":4}}`)
		}))
		defer srv.Close()

		m := NewManager(map[string]config.Model{
			"embed": {Provider: "sandclave", Model: SandclaveEmbedModel, BaseURL: srv.URL + "/v1", APIKey: "k"},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))

		vecs, _, err := m.Embed(context.Background(), "embed", []string{"hello world"})
		if err != nil {
			t.Fatalf("Embed failed: %v", err)
		}
		if sentModel != SandclaveEmbedModel || len(vecs) != 1 || len(vecs[0]) != 1024 {
			t.Fatalf("unexpected embed response: model=%q len=%d dim=%d", sentModel, len(vecs), len(vecs[0]))
		}
	})

	t.Run("DefaultBaseURLConstant", func(t *testing.T) {
		cfg := normalizeSandclaveConfig(config.Model{Provider: "sandclave", Model: SandclaveAutoModel}, []Message{{Role: "user", Content: "hi"}}, Opts{})
		if cfg.BaseURL != SandclaveDefaultBaseURL {
			t.Fatalf("BaseURL = %q, want %q", cfg.BaseURL, SandclaveDefaultBaseURL)
		}
	})
}
