package llm

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/media"
)

func decisionManager(srv *httptest.Server, provider, modelName, baseURL string) *Manager {
	if baseURL == "" && srv != nil {
		baseURL = srv.URL
	}
	m := NewManager(map[string]config.Model{
		"dec": {
			Provider: provider,
			Model:    modelName,
			BaseURL:  baseURL,
			APIKey:   "test-key",
			Retry:    1,
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return m
}

func TestOpenAIDecisionsWire(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)

		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "gpt-6-luna",
			"answers": [
				{"type": "predicate", "name": "damaged", "probability": 0.95},
				{"type": "choice", "name": "queue", "choice": "returns", "probabilities": {"returns": 0.82, "billing": 0.18}, "confidence": 0.79},
				{"type": "score", "name": "severity", "score": 2.7, "probabilities": {"Low": 0.02, "Medium": 0.26, "High": 0.72}}
			],
			"usage": {
				"input_tokens": 84,
				"input_tokens_details": {"cached_tokens": 12, "cache_write_tokens": 4},
				"output_tokens": 0,
				"output_tokens_details": {"reasoning_tokens": 0}
			}
		}`))
	}))
	defer srv.Close()

	mgr := decisionManager(srv, "openai-decisions", "gpt-6-luna", srv.URL+"/v1")
	res, err := mgr.Decide(context.Background(), "dec", DecisionRequest{
		Input: "Screen cracked on arrival",
		Questions: []DecisionQuestion{
			{Name: "damaged", Type: "boolean", Instructions: "Is the item damaged?"},
			{
				Name:         "queue",
				Type:         "choice",
				Instructions: "Pick queue",
				Choices: []DecisionChoice{
					{Value: "returns", Description: "Physical returns"},
					{Value: "billing", Description: "Invoices"},
				},
			},
			{
				Name:         "severity",
				Type:         "score",
				Instructions: "Rate severity",
				Levels: []DecisionLevel{
					{Label: "Low", Description: "Minor"},
					{Label: "Medium", Description: "Standard"},
					{Label: "High", Description: "Urgent"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if gotPath != "/v1/decisions" {
		t.Fatalf("path = %q, want /v1/decisions", gotPath)
	}
	if gotAuth != "Bearer test-key" {
		t.Fatalf("auth = %q, want Bearer test-key", gotAuth)
	}
	qs, _ := gotBody["questions"].([]any)
	if len(qs) != 3 {
		t.Fatalf("questions len = %d, want 3", len(qs))
	}
	if qs[0].(map[string]any)["type"] != "predicate" {
		t.Fatalf("first question type = %v, want predicate", qs[0].(map[string]any)["type"])
	}
	if res.Answers["damaged"].Value == nil || !*res.Answers["damaged"].Value {
		t.Fatalf("damaged.Value = %v, want true", res.Answers["damaged"].Value)
	}
	if res.Answers["queue"].Choice != "returns" {
		t.Fatalf("queue.Choice = %q, want returns", res.Answers["queue"].Choice)
	}
	if res.Answers["severity"].Score == nil || *res.Answers["severity"].Score != 2.7 {
		t.Fatalf("severity.Score = %v, want 2.7", res.Answers["severity"].Score)
	}
	if res.Usage.Input != 84 || res.Usage.Cached != 12 || res.Usage.CacheWrite != 4 || res.Usage.Output != 0 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestGeminiDecisionsWireAndRetry(t *testing.T) {
	var calls atomic.Int32
	var gotKey, gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		gotKey = r.Header.Get("x-goog-api-key")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)

		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{
			"answers": {
				"is_bug": {"type": "noul", "noul": 0.98, "confidence": 0.98},
				"urgency": {"type": "score", "score": 2.45, "probabilities": [0.0, 0.05, 0.45, 0.50], "legend": ["Low", "Medium", "High", "Critical"], "confidence": 0.92}
			},
			"usage_metadata": {"input_tokens": 142, "output_tokens": 0, "cached_tokens": 10}
		}`))
	}))
	defer srv.Close()

	mgr := decisionManager(srv, "gemini-decisions", "gemini-decision-1", srv.URL+"/v1beta")
	res, err := mgr.Decide(context.Background(), "dec", DecisionRequest{
		Parts: []media.Part{
			{Type: "text", Text: "Screenshot attached"},
			{Type: "image", MIME: "image/png", Data: "AQID"},
		},
		Questions: []DecisionQuestion{
			{Name: "is_bug", Type: "boolean", Instructions: "Is this a bug?"},
			{
				Name:         "urgency",
				Type:         "score",
				Instructions: "Severity",
				Levels: []DecisionLevel{
					{Label: "Low"},
					{Label: "Medium"},
					{Label: "High"},
					{Label: "Critical"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 (429 retry)", calls.Load())
	}
	if gotPath != "/v1beta/decisions" {
		t.Fatalf("path = %q, want /v1beta/decisions", gotPath)
	}
	if gotKey != "test-key" {
		t.Fatalf("x-goog-api-key = %q, want test-key", gotKey)
	}
	parts, _ := gotBody["input"].([]any)
	if len(parts) != 2 || parts[1].(map[string]any)["type"] != "image" {
		t.Fatalf("unexpected multimodal input: %#v", gotBody["input"])
	}
	if res.Answers["is_bug"].Probability == nil || *res.Answers["is_bug"].Probability != 0.98 {
		t.Fatalf("is_bug.Probability = %v, want 0.98", res.Answers["is_bug"].Probability)
	}
	if res.Answers["urgency"].Probabilities["Critical"] != 0.50 {
		t.Fatalf("urgency Critical prob = %v, want 0.50", res.Answers["urgency"].Probabilities)
	}
	if res.Usage.Input != 142 || res.Usage.Cached != 10 || res.Usage.Output != 0 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestSystemOneDecisionsWireAndChatRejection(t *testing.T) {
	var gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)

		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "jev-1.13.0",
			"answers": {
				"department": {"type": "choice", "choice": "billing", "probabilities": {"billing": 0.94, "technical": 0.06}, "confidence": 0.94},
				"frustration": {"type": "score", "score": 1.2, "legend": ["Calm", "Frustrated", "Angry"], "probabilities": [0.1, 0.6, 0.3], "confidence": 0.75},
				"is_urgent": {"type": "noul", "noul": 0.97}
			},
			"usage": {"input_tokens": 55, "output_tokens": 0}
		}`))
	}))
	defer srv.Close()

	mgr := decisionManager(srv, "systemone", "jev-latest", srv.URL+"/v1")
	res, err := mgr.Decide(context.Background(), "dec", DecisionRequest{
		Input: map[string]any{"user_tier": "pro", "message": "Payouts failed for 3 days"},
		Questions: []DecisionQuestion{
			{
				Name:         "department",
				Type:         "choice",
				Instructions: "Which team?",
				Criteria:     map[string]string{"billing": "Payouts", "technical": "Bugs"},
			},
			{
				Name:         "frustration",
				Type:         "score",
				Instructions: "Frustration level",
				Levels:       []DecisionLevel{{Label: "Calm"}, {Label: "Frustrated"}, {Label: "Angry"}},
			},
			{
				Name:         "is_urgent",
				Type:         "noul",
				Instructions: "Is urgent?",
				Criteria:     map[string]string{"true": "Urgent", "false": "Not urgent"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if gotPath != "/v1/systemone" {
		t.Fatalf("path = %q, want /v1/systemone", gotPath)
	}
	if _, ok := gotBody["state"].(map[string]any); !ok {
		t.Fatalf("expected structured state object, got %T", gotBody["state"])
	}
	if res.Model != "jev-1.13.0" {
		t.Fatalf("model = %q, want jev-1.13.0", res.Model)
	}
	if res.Answers["is_urgent"].Value == nil || !*res.Answers["is_urgent"].Value {
		t.Fatalf("is_urgent.Value = %v, want true", res.Answers["is_urgent"].Value)
	}
	if res.Answers["is_urgent"].Confidence == nil || *res.Answers["is_urgent"].Confidence != 0.97 {
		t.Fatalf("is_urgent.Confidence = %v, want 0.97", res.Answers["is_urgent"].Confidence)
	}

	// Reject binary media on SystemOne.
	if _, err := mgr.Decide(context.Background(), "dec", DecisionRequest{
		Parts:     []media.Part{{Type: "image", MIME: "image/png", Data: "AQID"}},
		Questions: []DecisionQuestion{{Name: "q", Type: "boolean", Instructions: "ok?"}},
	}); err == nil {
		t.Fatal("expected error for binary image on systemone")
	}

	// Reject Chat() on decision-only provider.
	_, err = mgr.Chat(context.Background(), "dec", []Message{{Role: "user", Content: "hi"}}, Opts{})
	if err == nil || !strings.Contains(err.Error(), "llm.decide()") {
		t.Fatalf("expected decision-only Chat error, got %v", err)
	}
}
