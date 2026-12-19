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

type cellTestRTFunc func(*http.Request) (*http.Response, error)

func (f cellTestRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCellSharedGeminiUsesDownloadHTTPClientResolver(t *testing.T) {
	var apiHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/upload/") {
			if r.Header.Get("X-Goog-Upload-Command") == "start" {
				w.Header().Set("x-goog-upload-url", "http://"+r.Host+"/upload-target")
				w.WriteHeader(http.StatusOK)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"file": map[string]any{
					"name":  "files/abc",
					"uri":   "https://generativelanguage.googleapis.com/v1beta/files/abc",
					"state": "ACTIVE",
				},
			})
			return
		}
		if r.URL.Path == "/upload-target" {
			w.Header().Set("X-Goog-Upload-Status", "final")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"file": map[string]any{
					"name":  "files/abc",
					"uri":   "https://generativelanguage.googleapis.com/v1beta/files/abc",
					"state": "ACTIVE",
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{
				"content": map[string]any{
					"role":  "model",
					"parts": []map[string]any{{"text": "ok"}},
				},
				"finishReason": "STOP",
			}},
		})
	}))
	defer apiSrv.Close()

	var downloadClientHits atomic.Int32
	dlRT := cellTestRTFunc(func(req *http.Request) (*http.Response, error) {
		downloadClientHits.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"image/png"}},
			Body:       io.NopCloser(strings.NewReader("fake-png-bytes")),
			Request:    req,
		}, nil
	})

	mgr := NewManager(map[string]config.Model{
		"shared-gemini": {
			Provider: "gemini",
			Model:    "gemini-2.5-flash",
			APIKey:   "test-key",
			BaseURL:  apiSrv.URL,
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var seenCell string
	mgr.SetDownloadHTTPClientResolver(func(_ context.Context, cellID string) *http.Client {
		seenCell = cellID
		return &http.Client{Transport: dlRT}
	})

	ctx := WithCell(context.Background(), "cell-alpha")
	_, err := mgr.Chat(ctx, "shared-gemini", []Message{
		{
			Role: "user",
			Parts: []media.Part{
				{Type: "text", Text: "describe"},
				{Type: "image", URL: "http://remote-media.example/pic.png", MIME: "image/png"},
			},
		},
	}, Opts{})
	if err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if seenCell != "cell-alpha" {
		t.Fatalf("expected resolver cell-alpha, got %q", seenCell)
	}
	if downloadClientHits.Load() != 1 {
		t.Fatalf("expected cell download HTTP client hit once, got %d", downloadClientHits.Load())
	}
	if apiHits.Load() == 0 {
		t.Fatal("expected Gemini API request to still hit shared API server")
	}
}
