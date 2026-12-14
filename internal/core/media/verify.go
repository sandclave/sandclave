package media

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrIntegrityMismatch is returned by VerifyingStore when the bytes read for a
// content-addressed handle do not hash to the handle's SHA-256 digest.
var ErrIntegrityMismatch = errors.New("media store: content sha256 mismatch")

// VerifyingStore wraps an untrusted or bridged Store (such as a browser OPFS
// S3 bridge) and verifies SHA-256 digests on every ReadAll.
//
// It intentionally omits Presigner, PutPresigner, and BlobOpener so bridged
// stores never mint external presigned URLs or bypass ReadAll verification.
type VerifyingStore struct {
	inner Store
}

// NewVerifyingStore wraps inner with SHA-256 read verification and GC isolation.
func NewVerifyingStore(inner Store) *VerifyingStore {
	return &VerifyingStore{inner: inner}
}

// Put forwards writes to the underlying store.
func (v *VerifyingStore) Put(r io.Reader, mime string, pol Policy) (*Ref, error) {
	if v == nil || v.inner == nil {
		return nil, errors.New("media store: unavailable")
	}
	return v.inner.Put(r, mime, pol)
}

// ReadAll reads the blob from inner and verifies its SHA-256 matches handle.
func (v *VerifyingStore) ReadAll(handle string, limit int64) ([]byte, error) {
	if v == nil || v.inner == nil {
		return nil, errors.New("media store: unavailable")
	}
	if !ValidHandle(handle) {
		return nil, fmt.Errorf("media store: malformed handle %q", handle)
	}
	b, err := v.inner.ReadAll(handle, limit)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != strings.TrimPrefix(handle, "media:") {
		return nil, fmt.Errorf("%w: handle %s", ErrIntegrityMismatch, handle)
	}
	return b, nil
}

// List returns nil so host-wide mark-sweep GC does not enumerate or sweep
// external/untrusted per-cell stores.
func (v *VerifyingStore) List() ([]Blob, error) {
	return nil, nil
}

// Delete forwards deletions to the underlying store.
func (v *VerifyingStore) Delete(handle string) error {
	if v == nil || v.inner == nil {
		return nil
	}
	return v.inner.Delete(handle)
}

// BlobSize implements BlobSizer when the wrapped store supports it.
func (v *VerifyingStore) BlobSize(handle string) (int64, error) {
	if v == nil || v.inner == nil {
		return 0, errors.New("media store: unavailable")
	}
	if sizer, ok := v.inner.(BlobSizer); ok {
		return sizer.BlobSize(handle)
	}
	return 0, os.ErrNotExist
}

// LimitedStore bounds concurrent operations against a wrapped Store using a
// counting semaphore. Like VerifyingStore, it intentionally omits Presigner,
// PutPresigner, and BlobOpener.
type LimitedStore struct {
	inner Store
	sem   chan struct{}
}

// NewLimitedStore wraps inner with a per-store concurrency cap (default 4).
func NewLimitedStore(inner Store, maxConcurrent int) *LimitedStore {
	if maxConcurrent <= 0 {
		maxConcurrent = 4
	}
	return &LimitedStore{
		inner: inner,
		sem:   make(chan struct{}, maxConcurrent),
	}
}

func (l *LimitedStore) acquire() {
	l.sem <- struct{}{}
}

func (l *LimitedStore) release() {
	<-l.sem
}

// Put writes through the concurrency limiter.
func (l *LimitedStore) Put(r io.Reader, mime string, pol Policy) (*Ref, error) {
	if l == nil || l.inner == nil {
		return nil, errors.New("media store: unavailable")
	}
	l.acquire()
	defer l.release()
	return l.inner.Put(r, mime, pol)
}

// ReadAll reads through the concurrency limiter.
func (l *LimitedStore) ReadAll(handle string, limit int64) ([]byte, error) {
	if l == nil || l.inner == nil {
		return nil, errors.New("media store: unavailable")
	}
	l.acquire()
	defer l.release()
	return l.inner.ReadAll(handle, limit)
}

// List enumerates through the concurrency limiter.
func (l *LimitedStore) List() ([]Blob, error) {
	if l == nil || l.inner == nil {
		return nil, nil
	}
	l.acquire()
	defer l.release()
	return l.inner.List()
}

// Delete deletes through the concurrency limiter.
func (l *LimitedStore) Delete(handle string) error {
	if l == nil || l.inner == nil {
		return nil
	}
	l.acquire()
	defer l.release()
	return l.inner.Delete(handle)
}

// BlobSize implements BlobSizer when the wrapped store supports it.
func (l *LimitedStore) BlobSize(handle string) (int64, error) {
	if l == nil || l.inner == nil {
		return 0, errors.New("media store: unavailable")
	}
	sizer, ok := l.inner.(BlobSizer)
	if !ok {
		return 0, os.ErrNotExist
	}
	l.acquire()
	defer l.release()
	return sizer.BlobSize(handle)
}

// Unwrap returns the wrapped store without exposing VerifyingStore's inner store.
func (l *LimitedStore) Unwrap() Store {
	if l == nil {
		return nil
	}
	return l.inner
}

// UnwrapLimited strips outer LimitedStore concurrency wrappers so callers can
// inspect the underlying store capabilities while still routing I/O through the
// outer limited store.
func UnwrapLimited(st Store) Store {
	for {
		ls, ok := st.(*LimitedStore)
		if !ok || ls == nil {
			return st
		}
		st = ls.inner
	}
}
