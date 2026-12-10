package workerapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/s3media"
)

func TestWorkerAPIScopedBlobGrantsAndPoll(t *testing.T) {
	dir := t.TempDir()
	wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()

	blobs, err := media.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	refAllowed, err := blobs.Put(strings.NewReader("allowed bytes"), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	refOther, err := blobs.Put(strings.NewReader("secret other tenant"), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}

	plain, _, err := wq.MintToken(context.Background(), "w1", []string{"hk"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = wq.Enqueue(context.Background(), workerqueue.EnqueueRequest{
		ID:      "rj-1",
		Owner:   "bot|c1",
		Command: "cat in.txt",
		Labels:  []string{"hk"},
		Manifest: []files.Entry{
			{Path: "in.txt", Handle: refAllowed.Handle, Size: refAllowed.Size, MIME: "text/plain"},
		},
		WriteBackBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}

	h, err := New(Config{Queue: wq, Blobs: blobs})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated poll rejected.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/worker/api/v1/poll", strings.NewReader(`{"worker_id":"w1"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth poll = %d, want 401", rec.Code)
	}

	// Authenticated poll returns job + read grant ONLY for manifest handle.
	pollBody, _ := json.Marshal(map[string]any{"worker_id": "w1", "name": "hk-1", "labels": []string{"hk"}})
	req := httptest.NewRequest(http.MethodPost, "/worker/api/v1/poll", bytes.NewReader(pollBody))
	req.Header.Set("Authorization", "Bearer "+plain)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll failed: %d %s", rec.Code, rec.Body.String())
	}
	var pollOut struct {
		OK  bool        `json:"ok"`
		Job *JobPayload `json:"job"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pollOut)
	if pollOut.Job == nil || pollOut.Job.ID != "rj-1" {
		t.Fatalf("unexpected job payload: %+v", pollOut)
	}
	grant := pollOut.Job.ReadGrants[refAllowed.Handle]
	if grant == "" || pollOut.Job.WriteGrant == "" {
		t.Fatalf("missing read/write grants: %+v", pollOut.Job)
	}

	// GET allowed handle with valid grant succeeds.
	getReq := httptest.NewRequest(http.MethodGet, "/worker/api/v1/blobs/"+refAllowed.Handle, nil)
	getReq.Header.Set("Authorization", "Bearer "+plain)
	getReq.Header.Set("X-AF-Blob-Grant", grant)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK || rec.Body.String() != "allowed bytes" {
		t.Fatalf("allowed GET = %d %q", rec.Code, rec.Body.String())
	}

	// Cross-handle GET using refAllowed's grant for refOther is forbidden!
	badGet := httptest.NewRequest(http.MethodGet, "/worker/api/v1/blobs/"+refOther.Handle, nil)
	badGet.Header.Set("Authorization", "Bearer "+plain)
	badGet.Header.Set("X-AF-Blob-Grant", grant)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badGet)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-handle GET = %d, want 403", rec.Code)
	}

	// PUT new output blob using writeGrant succeeds.
	putReq := httptest.NewRequest(http.MethodPut, "/worker/api/v1/blobs/_", strings.NewReader("output ok"))
	putReq.Header.Set("Authorization", "Bearer "+plain)
	putReq.Header.Set("X-AF-Blob-Grant", pollOut.Job.WriteGrant)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, putReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"media:`) {
		t.Fatalf("blob PUT = %d %s", rec.Code, rec.Body.String())
	}
}

func TestWorkerAPIPresignedBlobs(t *testing.T) {
	dir := t.TempDir()
	wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()

	var mu sync.Mutex
	objects := map[string][]byte{}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[key] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			if _, ok := objects[key]; ok {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodGet:
			if b, ok := objects[key]; ok {
				_, _ = w.Write(b)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer s3Srv.Close()

	blobs, err := s3media.New(config.MediaS3{
		Bucket:         "media-bucket",
		Region:         "us-east-1",
		Endpoint:       s3Srv.URL,
		PublicEndpoint: s3Srv.URL,
		AccessKey:      "AKID",
		SecretKey:      "SECRET",
	})
	if err != nil {
		t.Fatal(err)
	}
	inRef, err := blobs.Put(strings.NewReader("input-via-s3"), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}

	plain, _, err := wq.MintToken(context.Background(), "w1", []string{"hk"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = wq.Enqueue(context.Background(), workerqueue.EnqueueRequest{
		ID:             "rj-s3",
		Owner:          "bot|c1",
		Command:        "echo hi",
		Labels:         []string{"hk"},
		Manifest:       []files.Entry{{Path: "in.txt", Handle: inRef.Handle, Size: inRef.Size, MIME: "text/plain"}},
		WriteBackBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}

	h, err := New(Config{Queue: wq, Blobs: blobs, MaxBlob: 1024})
	if err != nil {
		t.Fatal(err)
	}

	pollBody, _ := json.Marshal(map[string]any{"worker_id": "w1", "name": "hk-1", "labels": []string{"hk"}})
	req := httptest.NewRequest(http.MethodPost, "/worker/api/v1/poll", bytes.NewReader(pollBody))
	req.Header.Set("Authorization", "Bearer "+plain)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll failed: %d %s", rec.Code, rec.Body.String())
	}
	var pollOut struct {
		OK  bool        `json:"ok"`
		Job *JobPayload `json:"job"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pollOut)
	if pollOut.Job == nil || !pollOut.Job.PresignPut || pollOut.Job.ReadURLs[inRef.Handle] == "" {
		t.Fatalf("expected ReadURLs and PresignPut=true, got %+v", pollOut.Job)
	}
	if !strings.HasPrefix(pollOut.Job.ReadURLs[inRef.Handle], s3Srv.URL) {
		t.Fatalf("unexpected ReadURL: %s", pollOut.Job.ReadURLs[inRef.Handle])
	}

	outData := []byte("output-direct-to-s3")
	sum := sha256.Sum256(outData)
	outHandle := "media:" + hex.EncodeToString(sum[:])

	// Bad write grant rejected.
	badReq, _ := json.Marshal(map[string]any{
		"write_grant": "invalid.grant",
		"blobs":       []PresignPutRequest{{Handle: outHandle, Size: int64(len(outData)), MIME: "text/plain"}},
	})
	preq := httptest.NewRequest(http.MethodPost, "/worker/api/v1/blobs/presign-put", bytes.NewReader(badReq))
	preq.Header.Set("Authorization", "Bearer "+plain)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, preq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad grant presign-put = %d, want 403", rec.Code)
	}

	// Oversized request rejected.
	bigReq, _ := json.Marshal(map[string]any{
		"write_grant": pollOut.Job.WriteGrant,
		"blobs":       []PresignPutRequest{{Handle: outHandle, Size: 2048}},
	})
	preq = httptest.NewRequest(http.MethodPost, "/worker/api/v1/blobs/presign-put", bytes.NewReader(bigReq))
	preq.Header.Set("Authorization", "Bearer "+plain)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, preq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized presign-put = %d, want 400", rec.Code)
	}

	// Valid request mints presigned PUT URL for new blob and deduplicates existing input blob.
	goodReq, _ := json.Marshal(map[string]any{
		"write_grant": pollOut.Job.WriteGrant,
		"blobs": []PresignPutRequest{
			{Handle: outHandle, Size: int64(len(outData)), MIME: "text/plain"},
			{Handle: inRef.Handle, Size: inRef.Size, MIME: "text/plain"},
		},
	})
	preq = httptest.NewRequest(http.MethodPost, "/worker/api/v1/blobs/presign-put", bytes.NewReader(goodReq))
	preq.Header.Set("Authorization", "Bearer "+plain)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, preq)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid presign-put = %d %s", rec.Code, rec.Body.String())
	}
	var presignOut struct {
		OK      bool                               `json:"ok"`
		Targets map[string]*media.PresignPutResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &presignOut); err != nil {
		t.Fatal(err)
	}
	if !presignOut.Targets[inRef.Handle].Exists {
		t.Fatalf("expected existing blob to report Exists=true, got %+v", presignOut.Targets[inRef.Handle])
	}
	putTarget := presignOut.Targets[outHandle]
	if putTarget == nil || putTarget.Exists || putTarget.URL == "" {
		t.Fatalf("expected PUT URL for new blob, got %+v", putTarget)
	}

	// Upload directly to mock S3 using returned presigned URL & headers.
	s3Put, _ := http.NewRequest(http.MethodPut, putTarget.URL, bytes.NewReader(outData))
	s3Put.ContentLength = int64(len(outData))
	for k, v := range putTarget.Headers {
		s3Put.Header.Set(k, v)
	}
	s3Resp, err := http.DefaultClient.Do(s3Put)
	if err != nil {
		t.Fatalf("direct S3 PUT: %v", err)
	}
	s3Resp.Body.Close()
	if s3Resp.StatusCode != http.StatusOK {
		t.Fatalf("direct S3 PUT status = %d", s3Resp.StatusCode)
	}

	got, err := blobs.ReadAll(outHandle, 1<<20)
	if err != nil || string(got) != string(outData) {
		t.Fatalf("ReadAll uploaded blob = %q err=%v", got, err)
	}
}

func TestPresignPutBatchBudgetAndDynamicAsyncTTL(t *testing.T) {
	ctx := context.Background()
	wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq-budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()

	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer s3Srv.Close()

	blobs, err := s3media.New(config.MediaS3{
		Bucket:    "b",
		Region:    "us-east-1",
		Endpoint:  s3Srv.URL,
		AccessKey: "AKIA",
		SecretKey: "SECRET",
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{Queue: wq, Blobs: blobs, MaxBlob: 1024})
	if err != nil {
		t.Fatal(err)
	}

	plain, _, err := wq.MintToken(ctx, "pool", []string{"tier:high"})
	if err != nil {
		t.Fatal(err)
	}
	// Enqueue a 60-minute async job with write_back budget: 2 files, 500 bytes total.
	if _, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{
		Owner:          "coder|async",
		Scope:          "user:u1",
		Project:        "ws",
		Command:        "make build",
		Labels:         []string{"tier:high"},
		TimeoutMS:      int64((60 * time.Minute) / time.Millisecond),
		Background:     true,
		WriteBackFiles: 2,
		WriteBackBytes: 500,
	}); err != nil {
		t.Fatal(err)
	}

	pollReq := httptest.NewRequest(http.MethodPost, "/worker/api/v1/poll",
		bytes.NewBufferString(`{"worker_id":"w1","labels":["tier:high"],"provider":"gvisor","concurrency":4}`))
	pollReq.Header.Set("Authorization", "Bearer "+plain)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, pollReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll = %d %s", rec.Code, rec.Body.String())
	}
	var pollOut struct {
		Job *JobPayload `json:"job"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pollOut)
	if pollOut.Job == nil {
		t.Fatal("expected claimed job")
	}

	// Verify dynamic WriteGrant TTL covers 60m job runtime + 15m headroom.
	g, err := h.verifyGrantToken(pollOut.Job.WriteGrant, "put", "*")
	if err != nil {
		t.Fatalf("verifyGrantToken: %v", err)
	}
	if rem := time.Until(time.Unix(g.Exp, 0)); rem < 74*time.Minute {
		t.Fatalf("WriteGrant remaining TTL = %s, want >= 74m for 60m async job", rem)
	}

	mkHandle := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return "media:" + hex.EncodeToString(sum[:])
	}
	h1, h2, h3 := mkHandle("blob-1"), mkHandle("blob-2"), mkHandle("blob-3")

	postPresign := func(items []PresignPutRequest) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"write_grant": pollOut.Job.WriteGrant,
			"blobs":       items,
		})
		req := httptest.NewRequest(http.MethodPost, "/worker/api/v1/blobs/presign-put", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+plain)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Single batch exceeding total bytes (300 + 300 > 500) must be rejected up front.
	if rr := postPresign([]PresignPutRequest{
		{Handle: h1, Size: 300},
		{Handle: h2, Size: 300},
	}); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "max_bytes") {
		t.Fatalf("expected max_bytes rejection, got %d %s", rr.Code, rr.Body.String())
	}

	// First valid call uses 200 bytes (1 file).
	if rr := postPresign([]PresignPutRequest{{Handle: h1, Size: 200}}); rr.Code != http.StatusOK {
		t.Fatalf("first presign = %d %s", rr.Code, rr.Body.String())
	}

	// Second cumulative call exceeding total bytes (200 + 350 > 500) rejected.
	if rr := postPresign([]PresignPutRequest{{Handle: h2, Size: 350}}); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "max_bytes") {
		t.Fatalf("expected cumulative max_bytes rejection, got %d %s", rr.Code, rr.Body.String())
	}

	// Second valid call uses 100 bytes (2nd file).
	if rr := postPresign([]PresignPutRequest{{Handle: h2, Size: 100}}); rr.Code != http.StatusOK {
		t.Fatalf("second presign = %d %s", rr.Code, rr.Body.String())
	}

	// Third call exceeds max_files (2).
	if rr := postPresign([]PresignPutRequest{{Handle: h3, Size: 10}}); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "max_files") {
		t.Fatalf("expected cumulative max_files rejection, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestWorkerAPIScopedTokenCannotShedBrowserScope(t *testing.T) {
	dir := t.TempDir()
	wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()
	ctx := context.Background()

	plain, _, err := wq.MintToken(ctx, "browser-a", []string{"unkernel", "browser:demo-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{
		ID:      "rj-unlabeled",
		Owner:   "bot|other",
		Command: "echo other",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{
		ID:      "rj-other-browser",
		Owner:   "bot|b",
		Command: "echo b",
		Labels:  []string{"unkernel", "browser:demo-b"},
	}); err != nil {
		t.Fatal(err)
	}

	h, err := New(Config{Queue: wq})
	if err != nil {
		t.Fatal(err)
	}

	// Client attempts to omit browser:demo-a from poll labels; handler must retain it.
	pollBody, _ := json.Marshal(map[string]any{"worker_id": "bw-a", "labels": []string{"unkernel"}})
	req := httptest.NewRequest(http.MethodPost, "/worker/api/v1/poll", bytes.NewReader(pollBody))
	req.Header.Set("Authorization", "Bearer "+plain)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK  bool        `json:"ok"`
		Job *JobPayload `json:"job"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Job != nil {
		t.Fatalf("scoped token must not claim unlabeled or other-tenant job, got %+v", out.Job)
	}
}

type badDigestStore struct {
	media.Store
	override map[string][]byte
}

func (b *badDigestStore) ReadAll(handle string, limit int64) ([]byte, error) {
	if raw, ok := b.override[handle]; ok {
		return raw, nil
	}
	return b.Store.ReadAll(handle, limit)
}

func TestScopedBlobRoutingAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()
	defFS, err := media.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	demoFS, err := media.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tamper := &badDigestStore{Store: demoFS, override: map[string][]byte{}}
	router := media.NewScopedStoreRouter(defFS, func(cellID string) (media.Store, bool) {
		if cellID == "demo-opfs" {
			return media.NewVerifyingStore(tamper), true
		}
		return nil, false
	}, 8)

	h, err := New(Config{Queue: wq, Blobs: router})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := demoFS.Put(strings.NewReader("clean-opfs"), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}

	// Valid scoped GET returns clean bytes.
	grant := h.mintGrant("j-1", "cell:demo-opfs", ref.Handle, "get", 1024, time.Minute)
	plain, _, err := wq.MintToken(ctx, "w1", []string{"browser:demo-opfs"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/worker/api/v1/blobs/"+ref.Handle, nil)
	req.Header.Set("Authorization", "Bearer "+plain)
	req.Header.Set("X-AF-Blob-Grant", grant)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "clean-opfs" {
		t.Fatalf("scoped GET = (%d, %q)", rec.Code, rec.Body.String())
	}

	// Tampered bytes in scoped store must be rejected by VerifyingStore before responding.
	tamper.override[ref.Handle] = []byte("evil-bytes")
	req2 := httptest.NewRequest(http.MethodGet, "/worker/api/v1/blobs/"+ref.Handle, nil)
	req2.Header.Set("Authorization", "Bearer "+plain)
	req2.Header.Set("X-AF-Blob-Grant", grant)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatalf("expected tampered scoped GET to fail, got 200 %q", rec2.Body.String())
	}
}
