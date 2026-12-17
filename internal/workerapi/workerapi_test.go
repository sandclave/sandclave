package workerapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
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
	proofs := map[string]string{}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[key] = b
			proofs[key] = r.Header.Get("X-Amz-Meta-Sandclave-Upload")
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			if _, ok := objects[key]; ok {
				w.Header().Set("X-Amz-Meta-Sandclave-Upload", proofs[key])
				w.Header().Set("Content-Length", fmt.Sprint(len(objects[key])))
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

	if wq.HasUpload(context.Background(), pollOut.Job.LeaseToken, outHandle, int64(len(outData))) {
		t.Fatal("presigning granted access before upload")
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

	if !blobs.VerifyJobPut(outHandle, int64(len(outData)), pollOut.Job.LeaseToken) || blobs.VerifyJobPut(outHandle, int64(len(outData)), "another-lease") {
		t.Fatal("direct upload did not bind lease")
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
	plain, tok, err := wq.MintToken(ctx, "w1", []string{"browser:demo-opfs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{ID: "j-1", Scope: "cell:demo-opfs", Labels: tok.Labels}); err != nil {
		t.Fatal(err)
	}
	job, err := wq.Poll(ctx, workerqueue.PollRequest{WorkerID: "w1", TokenID: tok.ID, Labels: tok.Labels})
	if err != nil || job == nil {
		t.Fatal(err)
	}
	grant := h.mintGrant(job.LeaseToken, job.ID, job.Scope, ref.Handle, "get", 1024, time.Minute)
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

type mockNixResolver struct {
	manifest   *nixpkg.ClosureManifest
	resolveErr error
	narPath    string
	narSHA     string
	narSize    int64
	storePath  string
}

func (m *mockNixResolver) ResolveClosure(_ context.Context, guestSystem string, packages []string, _ int64) (*nixpkg.ClosureManifest, error) {
	if m.resolveErr != nil {
		return nil, m.resolveErr
	}
	if strings.TrimSpace(guestSystem) != "" {
		if _, err := nixpkg.ValidateGuestSystem(guestSystem); err != nil {
			return nil, err
		}
	}
	if len(packages) == 0 {
		return nil, fmt.Errorf("nixpkg: at least one package is required")
	}
	return m.manifest, nil
}

func (m *mockNixResolver) FetchNARByHash(_ context.Context, _ string, _ int64) (nixpkg.CachedNAR, string, error) {
	return nixpkg.CachedNAR{
		StorePath: m.storePath,
		BaseName:  filepath.Base(m.storePath),
		NARPath:   m.narPath,
		NarSize:   m.narSize,
	}, m.narSHA, nil
}

func TestWorkerAPINixResolveAndNarGet(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()

	tokA, metaA, err := wq.MintToken(ctx, "bw-a", []string{"unkernel", "browser:demo-a"})
	if err != nil {
		t.Fatal(err)
	}
	tokB, _, err := wq.MintToken(ctx, "bw-b", []string{"unkernel", "browser:demo-b"})
	if err != nil {
		t.Fatal(err)
	}

	// Disabled Nix returns 501.
	hDisabled, err := New(Config{Queue: wq})
	if err != nil {
		t.Fatal(err)
	}
	req501 := httptest.NewRequest(http.MethodPost, "/worker/api/v1/nix/resolve", strings.NewReader(`{"packages":["jq"],"system":"aarch64-linux"}`))
	req501.Header.Set("Authorization", "Bearer "+tokA)
	rec501 := httptest.NewRecorder()
	hDisabled.ServeHTTP(rec501, req501)
	if rec501.Code != http.StatusNotImplemented {
		t.Fatalf("disabled nix resolve = %d, want 501", rec501.Code)
	}

	// Prepare valid NAR fixture.
	var narBuf bytes.Buffer
	if err := nixpkg.WriteNAR(&narBuf, &nixpkg.NARNode{
		Kind: nixpkg.NARDirectory,
		Entries: map[string]*nixpkg.NARNode{
			"bin": {
				Kind: nixpkg.NARDirectory,
				Entries: map[string]*nixpkg.NARNode{
					"jq": {Kind: nixpkg.NARRegular, Executable: true, Data: []byte("ELF-JQ-ARM64")},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	narBytes := narBuf.Bytes()
	narPath := filepath.Join(dir, "jq.nar")
	if err := os.WriteFile(narPath, narBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(narBytes)
	narHex := hex.EncodeToString(sum[:])
	storeHash := strings.Repeat("0", 32)
	storePath := "/nix/store/" + storeHash + "-jq-1.7.1"

	h, err := New(Config{
		Queue: wq,
		Nix: &mockNixResolver{
			manifest: &nixpkg.ClosureManifest{
				Key:            "k1",
				System:         "aarch64-linux",
				Packages:       []string{"jq"},
				RootStorePaths: []string{storePath},
				TotalNarBytes:  int64(len(narBytes)),
				Entries: []nixpkg.ClosureEntry{{
					StorePath: storePath,
					BaseName:  storeHash + "-jq-1.7.1",
					StoreHash: storeHash,
					NarHash:   "sha256:" + nixpkg.EncodeNixBase32(sum[:]),
					NarSHA256: narHex,
					NarSize:   int64(len(narBytes)),
				}},
			},
			narPath:   narPath,
			narSHA:    narHex,
			narSize:   int64(len(narBytes)),
			storePath: storePath,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated resolve -> 401.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/worker/api/v1/nix/resolve", strings.NewReader(`{"packages":["jq"]}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth nix resolve = %d, want 401", rec.Code)
	}

	attempt := httptest.NewRequest(http.MethodPost, "/worker/api/v1/nix/resolve", strings.NewReader(`{"packages":["jq"]}`))
	attempt.Header.Set("Authorization", "Bearer "+tokA)
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, attempt)
	if denied.Code != 403 {
		t.Fatalf("idle resolve: %d", denied.Code)
	}
	if _, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{Packages: []string{"jq"}, Labels: metaA.Labels}); err != nil {
		t.Fatal(err)
	}
	if job, err := wq.Poll(ctx, workerqueue.PollRequest{TokenID: metaA.ID, WorkerID: "bw-a", Labels: metaA.Labels}); err != nil || job == nil {
		t.Fatal(err)
	}
	// Invalid system -> 400.
	reqBadSys := httptest.NewRequest(http.MethodPost, "/worker/api/v1/nix/resolve", strings.NewReader(`{"packages":["jq"],"system":"darwin"}`))
	reqBadSys.Header.Set("Authorization", "Bearer "+tokA)
	recBadSys := httptest.NewRecorder()
	h.ServeHTTP(recBadSys, reqBadSys)
	if recBadSys.Code != http.StatusBadRequest {
		t.Fatalf("bad system = %d, want 400", recBadSys.Code)
	}

	// Valid resolve -> 200 with signed nar_grant.
	reqOK := httptest.NewRequest(http.MethodPost, "/worker/api/v1/nix/resolve", strings.NewReader(`{"packages":["jq"],"system":"aarch64-linux"}`))
	reqOK.Header.Set("Authorization", "Bearer "+tokA)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", recOK.Code, recOK.Body.String())
	}
	var out struct {
		OK      bool `json:"ok"`
		Entries []struct {
			StoreHash string `json:"store_hash"`
			NarGrant  string `json:"nar_grant"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(recOK.Body.Bytes(), &out); err != nil || !out.OK || len(out.Entries) != 1 || out.Entries[0].NarGrant == "" {
		t.Fatalf("unexpected resolve response: %s", recOK.Body.String())
	}
	grant := out.Entries[0].NarGrant

	// Bad store hash -> 400.
	reqBadHash := httptest.NewRequest(http.MethodGet, "/worker/api/v1/nix/nar/invalid", nil)
	reqBadHash.Header.Set("Authorization", "Bearer "+tokA)
	recBadHash := httptest.NewRecorder()
	h.ServeHTTP(recBadHash, reqBadHash)
	if recBadHash.Code != http.StatusBadRequest {
		t.Fatalf("bad hash = %d, want 400", recBadHash.Code)
	}

	// Cross-token replay -> 403.
	reqCross := httptest.NewRequest(http.MethodGet, "/worker/api/v1/nix/nar/"+storeHash, nil)
	reqCross.Header.Set("Authorization", "Bearer "+tokB)
	reqCross.Header.Set("X-AF-Nix-Grant", grant)
	recCross := httptest.NewRecorder()
	h.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("cross-token nix grant = %d, want 403", recCross.Code)
	}

	// Tampered grant -> 403.
	reqTamper := httptest.NewRequest(http.MethodGet, "/worker/api/v1/nix/nar/"+storeHash, nil)
	reqTamper.Header.Set("Authorization", "Bearer "+tokA)
	reqTamper.Header.Set("X-AF-Nix-Grant", grant+"00")
	recTamper := httptest.NewRecorder()
	h.ServeHTTP(recTamper, reqTamper)
	if recTamper.Code != http.StatusForbidden {
		t.Fatalf("tampered grant = %d, want 403", recTamper.Code)
	}

	// Raw NAR GET -> 200.
	reqRaw := httptest.NewRequest(http.MethodGet, "/worker/api/v1/nix/nar/"+storeHash, nil)
	reqRaw.Header.Set("Authorization", "Bearer "+tokA)
	reqRaw.Header.Set("X-AF-Nix-Grant", grant)
	recRaw := httptest.NewRecorder()
	h.ServeHTTP(recRaw, reqRaw)
	if recRaw.Code != http.StatusOK || !bytes.Equal(recRaw.Body.Bytes(), narBytes) {
		t.Fatalf("raw NAR GET = (%d, len=%d), want (200, len=%d)", recRaw.Code, recRaw.Body.Len(), len(narBytes))
	}
	if recRaw.Header().Get("X-Nix-Nar-SHA256") != narHex {
		t.Fatalf("missing/wrong X-Nix-Nar-SHA256 header: %q", recRaw.Header().Get("X-Nix-Nar-SHA256"))
	}

	// Gzipped NAR GET -> 200 and gunzips to exact NAR bytes.
	reqGz := httptest.NewRequest(http.MethodGet, "/worker/api/v1/nix/nar/"+storeHash, nil)
	reqGz.Header.Set("Authorization", "Bearer "+tokA)
	reqGz.Header.Set("X-AF-Nix-Grant", grant)
	reqGz.Header.Set("Accept-Encoding", "gzip")
	recGz := httptest.NewRecorder()
	h.ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusOK || recGz.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip NAR GET = %d enc=%q", recGz.Code, recGz.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(recGz.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	gunzipped, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || !bytes.Equal(gunzipped, narBytes) {
		t.Fatalf("gunzipped NAR mismatch: err=%v len=%d", err, len(gunzipped))
	}
}

func TestLimitedVerifyingStoreOPFSAndCancelledJobCompletion(t *testing.T) {
	ctx := context.Background()
	st, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tok, _, err := st.MintToken(ctx, "opfs", nil)
	if err != nil {
		t.Fatal(err)
	}
	base, err := media.Open(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	limited := media.NewLimitedStore(media.NewVerifyingStore(base), 2)
	h, err := New(Config{Queue: st, Blobs: limited})
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("opfs-result")
	ref, err := limited.Put(bytes.NewReader(payload), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enqueue(ctx, workerqueue.EnqueueRequest{ID: "j-opfs", Command: "echo ok", WriteBackFiles: 5, WriteBackBytes: 1024}); err != nil {
		t.Fatal(err)
	}
	pollRec := httptest.NewRecorder()
	pollReq := httptest.NewRequest(http.MethodPost, Prefix+"/poll", strings.NewReader(`{"worker_id":"w-opfs","concurrency":1}`))
	pollReq.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("poll=%d %s", pollRec.Code, pollRec.Body.String())
	}
	var pollOut struct {
		Job *struct {
			ID         string `json:"id"`
			LeaseToken string `json:"lease_token"`
		} `json:"job"`
	}
	if err := json.Unmarshal(pollRec.Body.Bytes(), &pollOut); err != nil || pollOut.Job == nil {
		t.Fatalf("decode poll: %v", err)
	}
	compBody, _ := json.Marshal(map[string]any{
		"lease_token": pollOut.Job.LeaseToken,
		"worker_id":   "w-opfs",
		"status":      "completed",
		"added":       []map[string]any{{"path": "out.txt", "handle": ref.Handle, "size": len(payload)}},
	})
	compRec := httptest.NewRecorder()
	compReq := httptest.NewRequest(http.MethodPost, Prefix+"/jobs/j-opfs/complete", bytes.NewReader(compBody))
	compReq.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete with LimitedStore(VerifyingStore) = %d %s", compRec.Code, compRec.Body.String())
	}

	// Cancelled job with Added files must transition to cancelled (200), not 403.
	if _, err := st.Enqueue(ctx, workerqueue.EnqueueRequest{ID: "j-can", Command: "sleep 5"}); err != nil {
		t.Fatal(err)
	}
	p2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodPost, Prefix+"/poll", strings.NewReader(`{"worker_id":"w-opfs","concurrency":1}`))
	r2.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(p2, r2)
	var p2Out struct {
		Job *struct {
			LeaseToken string `json:"lease_token"`
		} `json:"job"`
	}
	_ = json.Unmarshal(p2.Body.Bytes(), &p2Out)
	_, _ = st.RequestCancel(ctx, "j-can")
	c2Body, _ := json.Marshal(map[string]any{
		"lease_token": p2Out.Job.LeaseToken,
		"worker_id":   "w-opfs",
		"status":      "cancelled",
		"added":       []map[string]any{{"path": "out.txt", "handle": ref.Handle, "size": len(payload)}},
	})
	c2Rec := httptest.NewRecorder()
	c2Req := httptest.NewRequest(http.MethodPost, Prefix+"/jobs/j-can/complete", bytes.NewReader(c2Body))
	c2Req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(c2Rec, c2Req)
	if c2Rec.Code != http.StatusOK {
		t.Fatalf("cancelled complete = %d %s", c2Rec.Code, c2Rec.Body.String())
	}
	gotJob, _ := st.Get(ctx, "j-can")
	if gotJob.Status != workerqueue.StatusCancelled || len(gotJob.Added) != 0 {
		t.Fatalf("got cancelled job status=%s added=%v", gotJob.Status, gotJob.Added)
	}

	// Worker ID ownership: another token cannot hijack w-opfs while first token is active.
	tok2, _, err := st.MintToken(ctx, "other", nil)
	if err != nil {
		t.Fatal(err)
	}
	p3 := httptest.NewRecorder()
	r3 := httptest.NewRequest(http.MethodPost, Prefix+"/poll", strings.NewReader(`{"worker_id":"w-opfs","concurrency":1}`))
	r3.Header.Set("Authorization", "Bearer "+tok2)
	h.ServeHTTP(p3, r3)
	if p3.Code != http.StatusForbidden {
		t.Fatalf("hijacked worker_id poll = %d, want 403", p3.Code)
	}
}

func TestLongPollWakeAndRevocation(t *testing.T) {
	for _, mode := range []string{"notify", "replica", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ctx := t.Context()
			q, err := workerqueue.Open(filepath.Join(dir, "queue.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer q.Close()
			b, err := media.Open(filepath.Join(dir, "media"))
			if err != nil {
				t.Fatal(err)
			}
			h, err := New(Config{Queue: q, Blobs: b})
			if err != nil {
				t.Fatal(err)
			}
			raw, token, err := q.MintToken(ctx, "worker", []string{"hk"})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(ctx, "POST", "/worker/api/v1/poll", strings.NewReader(`{"worker_id":"hk1","wait_ms":2500}`))
			req.Header.Set("Authorization", "Bearer "+raw)
			resp := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); h.ServeHTTP(resp, req) }()
			// Wait until the poll is parked with a cached, empty snapshot.
			until := time.Now().Add(2 * time.Second)
			for {
				h.probeMu.Lock()
				parked := h.probeGeneration != nil
				h.probeMu.Unlock()
				if parked {
					break
				}
				if time.Now().After(until) {
					t.Fatal("poll never parked")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if mode == "revoke" {
				if err := q.RevokeToken(ctx, token.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := q.Enqueue(ctx, workerqueue.EnqueueRequest{ID: "job", Labels: []string{"hk"}}); err != nil {
				t.Fatal(err)
			}
			if mode != "replica" {
				h.NotifyQueued()
			}
			select {
			case <-done:
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("missed wakeup")
			}
			if mode == "revoke" {
				r, err := q.Get(ctx, "job")
				if resp.Code != 401 || err != nil || r.Status != workerqueue.StatusQueued {
					t.Fatalf("revoked poll %d: %+v %v", resp.Code, r, err)
				}
			} else if resp.Code != 200 || !strings.Contains(resp.Body.String(), `"id":"job"`) {
				t.Fatalf("poll %d: %s", resp.Code, resp.Body.String())
			}
		})
	}
}
