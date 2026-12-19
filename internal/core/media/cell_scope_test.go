package media

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTargetSpecHTTPClientOverrideAndCellGrant(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "hello-via-custom-client")
	}))
	defer srv.Close()

	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("media.Open: %v", err)
	}
	cat := NewCatalog(newMemKV())
	svc := NewService(ServiceOptions{Primary: store, Catalog: cat, EnforceScope: true})

	blob, err := svc.MaterializeBytes(ctx, "cell:c1", Part{
		Type: "file",
		URL:  srv.URL + "/file.txt",
		MIME: "text/plain",
		Name: "file.txt",
	}, TargetSpec{
		AllowURLFetch: true,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("MaterializeBytes with custom HTTPClient failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected custom HTTPClient to reach server once, got %d", hits.Load())
	}
	if string(blob.Bytes) != "hello-via-custom-client" {
		t.Fatalf("unexpected bytes: %q", string(blob.Bytes))
	}

	// Ingest under user:cell:c1; Authorizing with cell:c1 must succeed, cell:c2 must fail.
	part, err := svc.IngestBytes(ctx, []byte("secret"), IngestOptions{
		MIME:   "text/plain",
		Scope:  "user:cell:c1",
		Origin: "channel",
	})
	if err != nil {
		t.Fatalf("IngestBytes failed: %v", err)
	}
	if err := svc.Authorize(ctx, "cell:c1", part.Handle); err != nil {
		t.Fatalf("expected cell:c1 to authorize its own handle: %v", err)
	}
	if err := svc.Authorize(ctx, "cell:c2", part.Handle); err == nil {
		t.Fatal("expected cell:c2 to be denied cell:c1's handle")
	}
}
