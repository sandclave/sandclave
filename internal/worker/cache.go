// Package worker implements the external disaggregated task runner (`sandclave worker`)
// with a content-addressed SHA-256 NVMe LRU cache.
package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
)

// Cache is a content-addressed disk cache (media:<sha256>) with atomic rename
// and LRU eviction capped by maxBytes.
type Cache struct {
	dir      string
	maxBytes int64
	mu       sync.Mutex
	entries  map[string]*cacheEntry

	Hits   atomic.Int64
	Misses atomic.Int64
}

type cacheEntry struct {
	handle   string
	path     string
	size     int64
	lastUsed time.Time
}

// OpenCache opens or creates a blob cache under dir capped at maxBytes (0 = 4 GiB).
func OpenCache(dir string, maxBytes int64) (*Cache, error) {
	if maxBytes <= 0 {
		maxBytes = 4 << 30
	}
	blobsDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobsDir, 0o750); err != nil {
		return nil, fmt.Errorf("worker cache: %w", err)
	}
	c := &Cache{
		dir:      blobsDir,
		maxBytes: maxBytes,
		entries:  make(map[string]*cacheEntry),
	}
	if items, err := os.ReadDir(blobsDir); err == nil {
		for _, it := range items {
			if it.IsDir() || strings.HasPrefix(it.Name(), ".") {
				continue
			}
			h := "media:" + it.Name()
			if !media.ValidHandle(h) {
				continue
			}
			if info, err := it.Info(); err == nil {
				c.entries[h] = &cacheEntry{
					handle:   h,
					path:     filepath.Join(blobsDir, it.Name()),
					size:     info.Size(),
					lastUsed: info.ModTime(),
				}
			}
		}
	}
	return c, nil
}

// Get copies the cached blob into dstPath if present on disk, recording a cache hit.
func (c *Cache) Get(handle, dstPath string, exec bool) bool {
	if !media.ValidHandle(handle) {
		c.Misses.Add(1)
		return false
	}
	c.mu.Lock()
	e, ok := c.entries[handle]
	if ok {
		e.lastUsed = time.Now()
	}
	c.mu.Unlock()
	if !ok {
		c.Misses.Add(1)
		return false
	}
	if err := copyFile(e.path, dstPath, exec); err != nil {
		c.mu.Lock()
		delete(c.entries, handle)
		c.mu.Unlock()
		c.Misses.Add(1)
		return false
	}
	c.Hits.Add(1)
	return true
}

// Put streams r into the cache using atomic rename, verifies handle sha256 if
// non-empty, evicts LRU entries above maxBytes, and returns the verified handle and size.
func (c *Cache) Put(handle string, r io.Reader) (string, int64, error) {
	tmp, err := os.CreateTemp(c.dir, ".blob-*")
	if err != nil {
		return "", 0, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	closeErr := tmp.Close()
	if err != nil {
		return "", 0, err
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	computed := "media:" + hex.EncodeToString(h.Sum(nil))
	if handle != "" && handle != "_" && handle != computed {
		return "", 0, fmt.Errorf("worker cache: digest mismatch got %s want %s", computed, handle)
	}
	sumHex := strings.TrimPrefix(computed, "media:")
	finalPath := filepath.Join(c.dir, sumHex)

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[computed]; !exists {
		if err := os.Rename(tmpPath, finalPath); err != nil {
			if _, statErr := os.Stat(finalPath); statErr != nil {
				return "", 0, err
			}
		}
		c.entries[computed] = &cacheEntry{
			handle:   computed,
			path:     finalPath,
			size:     n,
			lastUsed: time.Now(),
		}
	} else {
		c.entries[computed].lastUsed = time.Now()
	}
	c.evictLocked()
	return computed, n, nil
}

func (c *Cache) evictLocked() {
	var total int64
	list := make([]*cacheEntry, 0, len(c.entries))
	for _, e := range c.entries {
		total += e.size
		list = append(list, e)
	}
	if total <= c.maxBytes {
		return
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].lastUsed.Before(list[j].lastUsed)
	})
	for _, e := range list {
		if total <= c.maxBytes {
			break
		}
		if err := os.Remove(e.path); err == nil || errors.Is(err, os.ErrNotExist) {
			delete(c.entries, e.handle)
			total -= e.size
		}
	}
}

func copyFile(src, dst string, exec bool) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	mode := os.FileMode(0o644)
	if exec {
		mode = 0o755
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
