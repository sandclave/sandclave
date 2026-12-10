package media

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type tamperedStore struct {
	data  map[string][]byte
	sizes map[string]int64
}

func (s *tamperedStore) Put(r io.Reader, mime string, pol Policy) (*Ref, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return &Ref{Handle: "media:" + strings.Repeat("a", 64), MIME: mime, Size: int64(len(b))}, nil
}

func (s *tamperedStore) ReadAll(handle string, limit int64) ([]byte, error) {
	b, ok := s.data[handle]
	if !ok {
		return nil, errors.New("not found")
	}
	if int64(len(b)) > limit {
		return nil, ErrExceedsLimit
	}
	return b, nil
}

func (s *tamperedStore) List() ([]Blob, error) {
	return []Blob{{Handle: "media:" + strings.Repeat("b", 64), Size: 3, ModTime: time.Now()}}, nil
}

func (s *tamperedStore) Delete(handle string) error {
	delete(s.data, handle)
	return nil
}

func (s *tamperedStore) BlobSize(handle string) (int64, error) {
	sz, ok := s.sizes[handle]
	if !ok {
		return 0, errors.New("not found")
	}
	return sz, nil
}

type fakePresignStore struct {
	*FS
}

func (f *fakePresignStore) PresignGet(handle string, ttl time.Duration, opts PresignOptions) (string, error) {
	return "https://example.invalid/" + handle, nil
}

func (f *fakePresignStore) PresignPut(handle string, size int64, contentType string, ttl time.Duration) (*PresignPutResult, error) {
	return &PresignPutResult{URL: "https://example.invalid/put/" + handle}, nil
}

func TestVerifyingStore(t *testing.T) {
	fs, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vs := NewVerifyingStore(fs)

	// Interface suppression: VerifyingStore must never expose Presigner, PutPresigner, or BlobOpener.
	if _, ok := any(vs).(Presigner); ok {
		t.Fatal("VerifyingStore must not implement Presigner")
	}
	if _, ok := any(vs).(PutPresigner); ok {
		t.Fatal("VerifyingStore must not implement PutPresigner")
	}
	if _, ok := any(vs).(BlobOpener); ok {
		t.Fatal("VerifyingStore must not implement BlobOpener")
	}

	ref, err := vs.Put(strings.NewReader("hello opfs"), "text/plain", Policy{Allow: []string{"*"}, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	got, err := vs.ReadAll(ref.Handle, 1024)
	if err != nil || string(got) != "hello opfs" {
		t.Fatalf("ReadAll = (%q, %v), want hello opfs", string(got), err)
	}
	sz, err := vs.BlobSize(ref.Handle)
	if err != nil || sz != int64(len("hello opfs")) {
		t.Fatalf("BlobSize = (%d, %v)", sz, err)
	}
	if list, err := vs.List(); err != nil || len(list) != 0 {
		t.Fatalf("List() = (%+v, %v), want empty slice for GC isolation", list, err)
	}

	// Tampered bytes must fail with ErrIntegrityMismatch.
	fakeHandle := "media:" + strings.Repeat("0", 64)
	badInner := &tamperedStore{
		data:  map[string][]byte{fakeHandle: []byte("corrupted")},
		sizes: map[string]int64{fakeHandle: 9},
	}
	badVS := NewVerifyingStore(badInner)
	if _, err := badVS.ReadAll(fakeHandle, 1024); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch, got %v", err)
	}
}

type slowStore struct {
	inner   Store
	active  atomic.Int32
	maxSeen atomic.Int32
}

func (s *slowStore) enter() {
	cur := s.active.Add(1)
	for {
		prev := s.maxSeen.Load()
		if cur <= prev || s.maxSeen.CompareAndSwap(prev, cur) {
			break
		}
	}
	time.Sleep(15 * time.Millisecond)
	s.active.Add(-1)
}

func (s *slowStore) Put(r io.Reader, mime string, pol Policy) (*Ref, error) {
	s.enter()
	return s.inner.Put(r, mime, pol)
}
func (s *slowStore) ReadAll(handle string, limit int64) ([]byte, error) {
	s.enter()
	return s.inner.ReadAll(handle, limit)
}
func (s *slowStore) List() ([]Blob, error) { return s.inner.List() }
func (s *slowStore) Delete(handle string) error {
	return s.inner.Delete(handle)
}

func TestLimitedStoreConcurrency(t *testing.T) {
	fs, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	slow := &slowStore{inner: fs}
	lim := NewLimitedStore(slow, 2)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = lim.Put(bytes.NewReader([]byte(fmt.Sprintf("item-%d", i))), "text/plain", Policy{Allow: []string{"*"}, MaxBytes: 1024})
		}(i)
	}
	wg.Wait()
	if got := slow.maxSeen.Load(); got > 2 {
		t.Fatalf("max concurrent = %d, want <= 2", got)
	}
}

func TestCellIDFromScope(t *testing.T) {
	cases := []struct {
		scope string
		want  string
	}{
		{"cell:demo-abc123", "demo-abc123"},
		{"cell:demo-abc123/assistant", "demo-abc123"},
		{"user:cell:demo-abc123", "demo-abc123"},
		{"user:cell:demo-abc123/s1", "demo-abc123"},
		{"agent:cell:demo-abc123/coder", "demo-abc123"},
		{"user:alice", ""},
		{"agent:assistant", ""},
		{"cell:..", ""},
		{"cell:.", ""},
		{"cell:bad?query=1", ""},
		{"cell:a\\b", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := CellIDFromScope(tc.scope); got != tc.want {
			t.Errorf("CellIDFromScope(%q) = %q, want %q", tc.scope, got, tc.want)
		}
	}
}

func TestScopedStoreRouterAndUnwrap(t *testing.T) {
	defFS, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defWrap := &fakePresignStore{FS: defFS}

	demoA, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	demoB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var resolveCalls atomic.Int32
	router := NewScopedStoreRouter(defWrap, func(cellID string) (Store, bool) {
		resolveCalls.Add(1)
		switch cellID {
		case "demo-a":
			return NewVerifyingStore(demoA), true
		case "demo-b":
			return NewVerifyingStore(demoB), true
		default:
			return nil, false
		}
	}, 1)

	// Router itself must not expose Presigner directly.
	if _, ok := any(router).(Presigner); ok {
		t.Fatal("ScopedStoreRouter must not implement Presigner directly")
	}
	// UnwrapDefault exposes the underlying default store's Presigner.
	if _, ok := UnwrapDefault(router).(Presigner); !ok {
		t.Fatal("UnwrapDefault(router) should expose default store's Presigner")
	}

	// Matched cell routes to its own store; non-demo falls back to default.
	stA := ResolveStore(router, "cell:demo-a")
	refA, err := stA.Put(strings.NewReader("only-in-a"), "text/plain", Policy{Allow: []string{"*"}, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defFS.ReadAll(refA.Handle, 1024); err == nil {
		t.Fatal("demo-a blob must not be written to default store")
	}
	if _, err := demoA.ReadAll(refA.Handle, 1024); err != nil {
		t.Fatalf("demo-a store missing blob: %v", err)
	}

	// Unmatched cell uses default store.
	stOther := ResolveStore(router, "cell:prod-1")
	if _, ok := stOther.(Presigner); !ok {
		t.Fatal("unmatched cell should resolve to default store with Presigner")
	}

	// Bounded cache eviction (maxEntries=1): prod-1 called resolve once (unmatched, uncached),
	// demo-a is cached (still 2 resolves), then demo-b evicts demo-a, forcing a re-resolve (4).
	_ = ResolveStore(router, "cell:demo-a")
	if resolveCalls.Load() != 2 {
		t.Fatalf("expected cached hit for demo-a, got %d resolves", resolveCalls.Load())
	}
	_ = ResolveStore(router, "cell:demo-b")
	_ = ResolveStore(router, "cell:demo-a")
	if resolveCalls.Load() != 4 {
		t.Fatalf("expected cache eviction with maxEntries=1, got %d resolves", resolveCalls.Load())
	}
}
