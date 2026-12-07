package moderation

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/safety"
	"github.com/sandclave/sandclave/internal/drivers/llm"
)

func TestClassifierUsesDecisionModel(t *testing.T) {
	var hitSystemOne bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/systemone" {
			hitSystemOne = true
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "jev-latest",
			"answers": {
				"classification": {
					"type": "choice",
					"choice": "block",
					"probabilities": {"safe": 0.04, "block": 0.96},
					"confidence": 0.96
				}
			},
			"usage": {"input_tokens": 18, "output_tokens": 0}
		}`))
	}))
	defer srv.Close()

	mgr := llm.NewManager(map[string]config.Model{
		"guard": {Provider: "systemone", Model: "jev-latest", BaseURL: srv.URL + "/v1", APIKey: "k"},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	client, err := New(mgr, Options{
		Name:   "guard",
		Model:  "guard",
		Prompt: "Classify message safety",
		Labels: []string{"safe", "block"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	v, err := client.Classify(context.Background(), safety.ClassifyRequest{
		Direction: "ingress",
		Text:      "malicious payload",
		Source:    "channel",
		Agent:     "bot",
	})
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	if !hitSystemOne {
		t.Fatal("expected /v1/systemone endpoint to be called")
	}
	if v.Label != "block" || v.Score != 0.96 || v.InputTokens != 18 || v.OutputTokens != 0 {
		t.Fatalf("unexpected verdict: %+v", v)
	}
}
