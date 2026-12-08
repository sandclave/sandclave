package s3media

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/media"
)

// mockS3 is a minimal in-memory S3: path-style /{bucket}/{key} with PUT/GET/
// HEAD. It records requests so tests can assert dedupe and signing.
type mockS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
	auths   []string
}

func newMockS3(t *testing.T) (*httptest.Server, *mockS3) {
	t.Helper()
	m := &mockS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.auths = append(m.auths, r.Header.Get("Authorization"))
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			m.puts++
			b, _ := io.ReadAll(r.Body)
			if wantB64 := strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Sha256")); wantB64 != "" {
				sum := sha256.Sum256(b)
				if gotB64 := base64.StdEncoding.EncodeToString(sum[:]); gotB64 != wantB64 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte("BadDigest"))
					return
				}
			}
			m.objects[key] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			if _, ok := m.objects[key]; ok {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				// ListObjectsV2: report every object under the prefix.
				// Object keys in this mock include the bucket segment
				// ("media-bucket/sandclave/<sha>"), so qualify the prefix.
				pfx := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/") + "/" + r.URL.Query().Get("prefix")
				var contents []string
				for k := range m.objects {
					if strings.HasPrefix(k, pfx) {
						// Real S3 reports keys without the bucket segment.
						contents = append(contents, fmt.Sprintf(
							"<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-09-21T00:00:00.000Z</LastModified></Contents>",
							strings.TrimPrefix(k, pfx[:len(pfx)-len(r.URL.Query().Get("prefix"))]), len(m.objects[k])))
					}
				}
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
					strings.Join(contents, "") + `</ListBucketResult>`))
				return
			}
			if b, ok := m.objects[key]; ok {
				w.Write(b)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodDelete:
			delete(m.objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, m
}

func newStore(t *testing.T, endpoint string) *Store {
	t.Helper()
	s, err := New(config.MediaS3{
		Bucket:    "media-bucket",
		Region:    "us-east-1",
		Endpoint:  endpoint,
		Prefix:    "sandclave",
		AccessKey: "AKID",
		SecretKey: "sekret",
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewRequiresConfig(t *testing.T) {
	if _, err := New(config.MediaS3{}); err == nil {
		t.Fatal("missing bucket/region should fail")
	}
	if _, err := New(config.MediaS3{Bucket: "b", Region: "r"}); err == nil {
		t.Fatal("missing credentials should fail")
	}
}

func TestPutReadRoundTrip(t *testing.T) {
	srv, m := newMockS3(t)
	s := newStore(t, srv.URL)

	ref, err := s.Put(strings.NewReader("photo-bytes"), "image/jpeg", media.Policy{Allow: []string{"image/*"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ref.Handle, "media:") || ref.Size != int64(len("photo-bytes")) {
		t.Fatalf("ref: %+v", ref)
	}
	// Object landed under the prefix (path-style: bucket/key), addressed by
	// content hash.
	sum := strings.TrimPrefix(ref.Handle, "media:")
	if got := string(m.objects["media-bucket/sandclave/"+sum]); got != "photo-bytes" {
		t.Fatalf("object missing at prefixed key: %v", m.objects)
	}
	// Every request carried a SigV4 Authorization header.
	for _, a := range m.auths {
		if !strings.HasPrefix(a, "AWS4-HMAC-SHA256 ") || !strings.Contains(a, "AKID") {
			t.Fatalf("unsigned request: %q", a)
		}
		if strings.Contains(a, "sekret") {
			t.Fatalf("secret must never appear on the wire: %q", a)
		}
	}
	// Round-trip.
	b, err := s.ReadAll(ref.Handle, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "photo-bytes" {
		t.Fatalf("read: %q", b)
	}
}

func TestPutDedupes(t *testing.T) {
	srv, m := newMockS3(t)
	s := newStore(t, srv.URL)

	body := func() io.Reader { return strings.NewReader("same-content") }
	if _, err := s.Put(body(), "text/plain", media.Policy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(body(), "text/plain", media.Policy{}); err != nil {
		t.Fatal(err)
	}
	if m.puts != 1 {
		t.Fatalf("same content should PUT once (HEAD dedupe), got %d", m.puts)
	}
}

func TestPutEnforcesLimit(t *testing.T) {
	srv, _ := newMockS3(t)
	s := newStore(t, srv.URL)
	_, err := s.Put(strings.NewReader("0123456789"), "text/plain", media.Policy{MaxBytes: 4, Allow: []string{"*"}})
	if err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("expected size-limit error, got %v", err)
	}
}

func TestReadAllMissing(t *testing.T) {
	srv, _ := newMockS3(t)
	s := newStore(t, srv.URL)
	_, err := s.ReadAll("media:"+strings.Repeat("ab", 32), 1<<20)
	if err == nil {
		t.Fatal("missing object should error")
	}
}

func TestReadAllRejectsBadHandle(t *testing.T) {
	srv, _ := newMockS3(t)
	s := newStore(t, srv.URL)
	if _, err := s.ReadAll("../etc/passwd", 1<<20); err == nil {
		t.Fatal("malformed handle should be rejected before any request")
	}
}

// TestListDelete: List enumerates blobs (handle, size, modtime) under the
// prefix and Delete removes them — the GC primitives.
func TestListDelete(t *testing.T) {
	srv, _ := newMockS3(t)
	st := newStore(t, srv.URL)

	r1, err := st.Put(strings.NewReader("alpha"), "text/plain", media.Policy{Allow: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(strings.NewReader("beta"), "text/plain", media.Policy{Allow: []string{"*"}}); err != nil {
		t.Fatal(err)
	}

	blobs, err := st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(blobs) != 2 {
		t.Fatalf("List() = %d blobs, want 2", len(blobs))
	}
	seen := map[string]media.Blob{}
	for _, b := range blobs {
		seen[b.Handle] = b
		if b.ModTime.IsZero() {
			t.Fatalf("blob %s must carry LastModified", b.Handle)
		}
	}
	if seen[r1.Handle].Size != 5 {
		t.Fatalf("sizes wrong: %+v", seen)
	}

	if err := st.Delete(r1.Handle); err != nil {
		t.Fatal(err)
	}
	blobs, _ = st.List()
	if len(blobs) != 1 || blobs[0].Handle == r1.Handle {
		t.Fatalf("after delete: %v", blobs)
	}
}

// TestCanonicalURIAndQuery: the exact canonicalization R2's strict SigV4
// validates. The bug class this guards: normalizing the URI (path.Clean
// strips the bucket-root trailing slash — LIST 403'd against real R2 while
// every object-path call passed) and '+'-for-space query escaping. The httptest
// mock cannot catch these because it never verifies signatures.
func TestCanonicalURIAndQuery(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://example.com/media-bucket/", "/media-bucket/"}, // bucket-root LIST: slash preserved
		{"https://example.com/media-bucket/sandclave/abc", "/media-bucket/sandclave/abc"},
		{"https://example.com", "/"},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := canonicalURI(u); got != c.want {
			t.Errorf("canonicalURI(%q) = %q, want %q", c.raw, got, c.want)
		}
	}

	q := url.Values{}
	q.Set("prefix", "agent flow/x+y~z") // space, slash, plus, tilde
	q.Add("tag", "b")
	q.Add("tag", "a") // multi-value: sorted by encoded value
	q.Set("list-type", "2")
	want := "list-type=2&prefix=agent%20flow%2Fx%2By~z&tag=a&tag=b"
	if got := canonicalQuery(q); got != want {
		t.Errorf("canonicalQuery = %q, want %q", got, want)
	}
}

// TestCanonicalRequestMatchesAWSVector: the canonical URI and query halves of
// the AWS-documented SigV4 example (GET iam.amazonaws.com Action=ListUsers,
// 2015-08-30) must match the published canonical request exactly. This is the
// local stand-in for signature validation the canned mock cannot do.
func TestCanonicalRequestMatchesAWSVector(t *testing.T) {
	u, err := url.Parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08")
	if err != nil {
		t.Fatal(err)
	}
	// From the AWS SigV4 signing documentation, canonical request lines 1-2:
	if got := canonicalURI(u); got != "/" {
		t.Errorf("canonicalURI = %q, want %q", got, "/")
	}
	if got := canonicalQuery(u.Query()); got != "Action=ListUsers&Version=2010-05-08" {
		t.Errorf("canonicalQuery = %q, want %q", got, "Action=ListUsers&Version=2010-05-08")
	}
	// RFC 3986 check the vector's shape implies: a space encodes as %20.
	q := url.Values{"prefix": {"a b"}}
	if got := canonicalQuery(q); got != "prefix=a%20b" {
		t.Errorf("space encoding = %q, want %q", got, "prefix=a%20b")
	}
}

// TestPresignGetMatchesAWSVector verifies our stdlib SigV4 presigner against
// the published AWS S3 query-string authentication test vector (GET /test.txt
// on examplebucket.s3.amazonaws.com, 20130524T000000Z, 86400s).
func TestPresignGetMatchesAWSVector(t *testing.T) {
	s, err := New(config.MediaS3{
		Bucket:    "examplebucket",
		Region:    "us-east-1",
		AccessKey: "AKIAIOSFODNN7EXAMPLE",
		SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time {
		return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	}
	got, err := s.presignURL("https://examplebucket.s3.amazonaws.com/test.txt", 24*time.Hour, media.PresignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := "https://examplebucket.s3.amazonaws.com/test.txt" +
		"?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z" +
		"&X-Amz-Expires=86400" +
		"&X-Amz-SignedHeaders=host" +
		"&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if got != want {
		t.Fatalf("presigned URL mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestPresignGetRoundTripAndOptions(t *testing.T) {
	srv, _ := newMockS3(t)
	s := newStore(t, srv.URL)
	s.now = func() time.Time {
		return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	}

	ref, err := s.Put(strings.NewReader("png-bytes"), "image/png", media.Policy{Allow: []string{"image/*"}})
	if err != nil {
		t.Fatal(err)
	}
	link, err := s.PresignGet(ref.Handle, 5*time.Minute, media.PresignOptions{
		ContentType: "image/png",
		Filename:    `dir/报告 "1".png`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(link, "sekret") {
		t.Fatalf("secret key must never appear in presigned URL: %s", link)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || q.Get("X-Amz-Expires") != "300" || q.Get("X-Amz-Signature") == "" {
		t.Fatalf("missing SigV4 params: %s", link)
	}
	if q.Get("response-content-type") != "image/png" {
		t.Fatalf("response-content-type = %q", q.Get("response-content-type"))
	}
	if cd := q.Get("response-content-disposition"); !strings.Contains(cd, "filename*=UTF-8''") || strings.Contains(cd, "dir/") || strings.Contains(cd, `""`) {
		t.Fatalf("response-content-disposition = %q", cd)
	}

	// The minted URL must fetch the stored blob directly.
	resp, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "png-bytes" {
		t.Fatalf("GET presigned URL = %d %q", resp.StatusCode, body)
	}
}

func TestPresignGetPublicEndpointAndValidation(t *testing.T) {
	s, err := New(config.MediaS3{
		Bucket:         "media-bucket",
		Region:         "us-east-1",
		Endpoint:       "http://minio.internal:9000",
		PublicEndpoint: "https://media.example.com",
		Prefix:         "af",
		AccessKey:      "AKID",
		SecretKey:      "sekret",
	})
	if err != nil {
		t.Fatal(err)
	}
	h := "media:" + strings.Repeat("a", 64)
	link, err := s.PresignGet(h, 10*time.Minute, media.PresignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "https://media.example.com/media-bucket/af/"+strings.Repeat("a", 64)+"?") {
		t.Fatalf("PublicEndpoint not used: %s", link)
	}
	if _, err := s.PresignGet("../bad", 5*time.Minute, media.PresignOptions{}); err == nil {
		t.Fatal("malformed handle should be rejected")
	}
	if _, err := s.PresignGet(h, 0, media.PresignOptions{}); err == nil {
		t.Fatal("zero ttl should be rejected")
	}
	if _, err := s.PresignGet(h, 8*24*time.Hour, media.PresignOptions{}); err == nil {
		t.Fatal("ttl > 7d should be rejected")
	}
}

func TestPresignPutRoundTripAndDedupe(t *testing.T) {
	srv, mock := newMockS3(t)
	s := newStore(t, srv.URL)

	body := []byte("presigned-put-payload")
	rawSum := sha256.Sum256(body)
	sumHex := hex.EncodeToString(rawSum[:])
	sumB64 := base64.StdEncoding.EncodeToString(rawSum[:])
	handle := "media:" + sumHex

	res, err := s.PresignPut(handle, int64(len(body)), "text/plain", 5*time.Minute)
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	if res.Exists || res.URL == "" {
		t.Fatalf("expected non-existing object with URL, got %+v", res)
	}
	if strings.Contains(res.URL, "SECRET") {
		t.Fatalf("secret key leaked into presigned PUT URL: %s", res.URL)
	}
	if !strings.Contains(res.URL, "X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bx-amz-checksum-sha256") {
		t.Fatalf("unexpected signed headers in URL: %s", res.URL)
	}
	if res.Headers["X-Amz-Checksum-Sha256"] != sumB64 {
		t.Fatalf("expected X-Amz-Checksum-Sha256=%s, got %+v", sumB64, res.Headers)
	}

	// Corrupted payload with the signed digest header must be rejected by S3.
	badReq, _ := http.NewRequest(http.MethodPut, res.URL, strings.NewReader("tampered-payload-xxxx"))
	badReq.ContentLength = int64(len(body))
	for k, v := range res.Headers {
		badReq.Header.Set(k, v)
	}
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("HTTP PUT corrupted: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on digest mismatch, got %d", badResp.StatusCode)
	}
	mock.puts = 0

	req, err := http.NewRequest(http.MethodPut, res.URL, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(body))
	for k, v := range res.Headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP PUT presigned URL: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT presigned status = %d, want 200", resp.StatusCode)
	}
	if mock.puts != 1 {
		t.Fatalf("mock puts = %d, want 1", mock.puts)
	}

	got, err := s.ReadAll(handle, 1<<20)
	if err != nil || string(got) != string(body) {
		t.Fatalf("ReadAll after presigned PUT = %q err=%v", got, err)
	}

	// Second PresignPut for same handle must short-circuit with Exists=true.
	dedup, err := s.PresignPut(handle, int64(len(body)), "", 5*time.Minute)
	if err != nil {
		t.Fatalf("PresignPut dedupe: %v", err)
	}
	if !dedup.Exists || dedup.URL != "" {
		t.Fatalf("expected Exists=true without URL, got %+v", dedup)
	}

	// Validation errors.
	if _, err := s.PresignPut("../bad", 10, "", time.Minute); err == nil {
		t.Fatal("expected malformed handle error")
	}
	if _, err := s.PresignPut(handle, -1, "", time.Minute); err == nil {
		t.Fatal("expected negative size error")
	}
	if _, err := s.PresignPut(handle, 10, "", 0); err == nil {
		t.Fatal("expected zero ttl error")
	}
	if _, err := s.PresignPut(handle, 10, "", 8*24*time.Hour); err == nil {
		t.Fatal("expected >7d ttl error")
	}
}

func TestPresignPutUsesAPIEndpointOverPublicEndpoint(t *testing.T) {
	srv, _ := newMockS3(t)
	s, err := New(config.MediaS3{
		Bucket:         "media-bucket",
		Region:         "us-east-1",
		Endpoint:       srv.URL,
		PublicEndpoint: "https://cdn.example.com/assets",
		AccessKey:      "AKIA",
		SecretKey:      "SECRET",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	raw := []byte("blob-for-worker")
	sum := sha256.Sum256(raw)
	handle := "media:" + hex.EncodeToString(sum[:])

	putRes, err := s.PresignPut(handle, int64(len(raw)), "application/octet-stream", 5*time.Minute)
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	uPut, err := url.Parse(putRes.URL)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(putRes.URL, "cdn.example.com") {
		t.Fatalf("PresignPut leaked public CDN host into PUT URL: %s", putRes.URL)
	}
	if wantHost, _ := url.Parse(srv.URL); uPut.Host != wantHost.Host {
		t.Fatalf("PresignPut host = %q, want %q", uPut.Host, wantHost.Host)
	}

	// Put the blob, then verify PresignGet STILL uses PublicEndpoint.
	req, _ := http.NewRequest(http.MethodPut, putRes.URL, strings.NewReader(string(raw)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT via PresignPut failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	getURL, err := s.PresignGet(handle, 5*time.Minute, media.PresignOptions{})
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}
	if !strings.HasPrefix(getURL, "https://cdn.example.com/assets/") {
		t.Fatalf("PresignGet should use PublicEndpoint, got %s", getURL)
	}
}
