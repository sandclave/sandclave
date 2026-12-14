// Package files implements the user-scoped file store: named project trees
// under an engine-resolved scope (user UUID for channel-originated turns,
// agent name otherwise), engine-native snapshot versioning (commits with a
// parent chain + named refs — deliberately not a git server), and a
// per-session scratch space with TTL.
//
// Bytes live in the same content-addressed blob store family as media
// (media.Store; fs or S3), so handles stay backend-agnostic and unchanged
// files dedupe across snapshots for free. Metadata lives in the runtime
// store's files_meta table, engine-owned like the message journal.
//
// Design rule (same as media): metadata/handle ops never transfer raw bytes
// across the script bridge; materialization is engine-side. Bounded UTF-8 text
// ops (ReadText, Grep, Patch) enforce explicit size and binary-safety limits.
package files

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/runtime"
)

// maxPath bounds one path segment chain; paths are metadata keys, not blobs.
const maxPath = 512

var (
	// ErrNotFound is returned for missing working-tree entries, refs, and
	// commits — and for scratch records past their TTL (lazy expiry).
	ErrNotFound = errors.New("not found")
	// ErrBadPath rejects paths that could traverse or forge keys.
	ErrBadPath = errors.New("invalid path")
	// ErrStorageQuota is returned when a write would exceed the tenant's storage cap.
	ErrStorageQuota = media.ErrStorageQuota
)

// Entry is one working-tree or scratch record: a named blob.
type Entry struct {
	Path     string `json:"path"`
	Handle   string `json:"handle"`
	Size     int64  `json:"size"`
	MIME     string `json:"mime,omitempty"`
	Ts       int64  `json:"ts"`
	Revision int64  `json:"revision"` // working-tree writes bump this per path
	// Exec marks the file executable. It is the only permission bit the store
	// carries: enough for a script to survive a round trip through a sandbox
	// job, without making the store a general permission system.
	Exec  bool   `json:"exec,omitempty"`
	Scope string `json:"scope,omitempty"`
}

// Commit is one snapshot: the full tree (path → handle) plus parent/message.
// Because handles are content-addressed, a commit is metadata only — no bytes
// are copied — and unchanged files are shared with every other snapshot.
type Commit struct {
	ID      string            `json:"id"`
	Parent  string            `json:"parent,omitempty"`
	Ts      int64             `json:"ts"`
	Message string            `json:"message"`
	Tree    map[string]string `json:"tree"`            // path → handle
	Sizes   map[string]int64  `json:"sizes,omitempty"` // handle → byte size
	// Exec lists the tree's executable paths. Absent on commits made before
	// the bit existed, which read as "nothing is executable".
	Exec map[string]bool `json:"exec,omitempty"`
}

// Manifest is what a checkout resolves to: the commit plus the file list a
// consumer materializes (engine-side) from.
type Manifest struct {
	Commit Commit  `json:"commit"`
	Files  []Entry `json:"files"` // tree entries with sizes resolved
}

// Manager owns the file store: blobs + metadata + scratch policy.
type Manager struct {
	blobs           media.Store
	meta            runtime.Rows
	ttl             time.Duration // 0 = scratch never expires
	maxBytes        int64
	maxScopeBytes   func(ctx context.Context, scope string) (int64, error)
	extraHandles    func(ctx context.Context, tenantID string) (map[string]int64, error)
	maxTotalBytes   int64
	extraAllHandles func(ctx context.Context) (map[string]int64, error)
	now             func() time.Time // test hook
	log             *slog.Logger
}

// SetScopeMaxBytes installs a per-tenant storage ceiling resolver and an optional
// extra-handles hook (such as media grants) so files and media share one unified
// deduplicated byte budget per tenant.
func (m *Manager) SetScopeMaxBytes(
	maxFn func(ctx context.Context, scope string) (int64, error),
	extraFn func(ctx context.Context, tenantID string) (map[string]int64, error),
) {
	if m == nil {
		return
	}
	m.maxScopeBytes = maxFn
	m.extraHandles = extraFn
}

// SetTotalMaxBytes installs an optional instance-wide storage ceiling across
// all scopes (including untenanted agent:* scopes) and an optional hook for
// extra handles such as media grants.
func (m *Manager) SetTotalMaxBytes(
	maxBytes int64,
	extraAllFn func(ctx context.Context) (map[string]int64, error),
) {
	if m == nil {
		return
	}
	m.maxTotalBytes = maxBytes
	m.extraAllHandles = extraAllFn
}

// TenantFromScope maps a files/media scope string ("user:<id>", "cell:<id>",
// "agent:cell:<id>/<name>") to its canonical tenant identifier ("" for
// untenanted engine-owned agent scopes).
func TenantFromScope(scope string) string {
	if strings.HasPrefix(scope, "user:") {
		return strings.TrimPrefix(scope, "user:")
	}
	if strings.HasPrefix(scope, "cell:") {
		rest := strings.TrimPrefix(scope, "cell:")
		if i := strings.IndexByte(rest, '/'); i > 0 {
			return "cell:" + rest[:i]
		}
		return scope
	}
	if strings.HasPrefix(scope, "agent:cell:") {
		rest := strings.TrimPrefix(scope, "agent:cell:")
		if i := strings.IndexByte(rest, '/'); i > 0 {
			return "cell:" + rest[:i]
		}
		return "cell:" + rest
	}
	return ""
}

// New builds a Manager over the given blob store and runtime store. ttl is
// the scratch TTL (0 disables expiry); maxBytes caps one file's size.
func New(blobs media.Store, meta runtime.Rows, ttl time.Duration, maxBytes int64, log *slog.Logger) *Manager {
	if maxBytes <= 0 {
		maxBytes = media.Policy{}.MaxOrDefault()
	}
	return &Manager{
		blobs:    blobs,
		meta:     meta,
		ttl:      ttl,
		maxBytes: maxBytes,
		now:      time.Now,
		log:      log.With("module", "files"),
	}
}

// validPath enforces the path contract: a relative, normalized, slash-only
// path with no traversal. Paths become part of metadata keys, so a hostile
// path must never be able to reach another scope.
func validPath(p string) error {
	if p == "" || len(p) > maxPath || !utf8.ValidString(p) {
		return fmt.Errorf("%w: empty/oversized path", ErrBadPath)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return fmt.Errorf("%w: %q is absolute", ErrBadPath, p)
	}
	if strings.ContainsAny(p, "\\\x00") {
		return fmt.Errorf("%w: %q contains forbidden characters", ErrBadPath, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: %q is not normalized", ErrBadPath, p)
		}
	}
	return nil
}

// key spaces: working tree, refs, commits are (scope, project, name);
// scratch is per-owner, not per-user-scoped.
func treeKey(scope, project, p string) string      { return "t|" + scope + "|" + project + "|" + p }
func treePrefix(scope, project, pfx string) string { return "t|" + scope + "|" + project + "|" + pfx }
func refKey(scope, project, ref string) string     { return "r|" + scope + "|" + project + "|" + ref }
func commitKey(scope, project, id string) string   { return "c|" + scope + "|" + project + "|" + id }
func scratchKey(owner, name string) string         { return "s|" + owner + "|" + name }

const allTreePrefix = "t|"

// Put writes one file into the working tree, content-addressed; the returned
// entry's Revision is the previous revision + 1 (1 for a new path). A path
// that was executable stays executable: a loop rewriting a script's text does
// not mean to change what it is.
func (m *Manager) Put(ctx context.Context, scope, project, p string, r io.Reader, mime string) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	return m.put(ctx, scope, project, p, r, mime, nil)
}

// PutFile is Put for a caller that knows the file's mode: a sandbox job's
// write-back, which sees the bit on disk.
func (m *Manager) PutFile(ctx context.Context, scope, project, p string, r io.Reader, mime string, exec bool) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	return m.put(ctx, scope, project, p, r, mime, &exec)
}

func (m *Manager) storeFor(scope string) media.Store {
	return media.ResolveStore(m.blobs, scope)
}

func (m *Manager) put(ctx context.Context, scope, project, p string, r io.Reader, mime string, exec *bool) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	if err := validPath(p); err != nil {
		return nil, err
	}
	ref, err := m.storeFor(scope).Put(r, mime, media.Policy{Allow: []string{"*"}, MaxBytes: m.maxBytes})
	if err != nil {
		return nil, err
	}
	key := treeKey(scope, project, p)
	if err := m.checkQuota(ctx, scope, key, ref.Handle, ref.Size); err != nil {
		return nil, err
	}
	var rev int64 = 1
	executable := false
	if prev, ok, err := m.getTree(ctx, scope, project, p); err != nil {
		return nil, err
	} else if ok {
		rev = prev.Revision + 1
		executable = prev.Exec
	}
	if exec != nil {
		executable = *exec
	}
	e := &Entry{Path: p, Handle: ref.Handle, Size: ref.Size, MIME: mime, Ts: m.now().Unix(), Revision: rev, Exec: executable}
	if err := m.putJSON(ctx, key, e, time.Time{}); err != nil {
		return nil, err
	}
	return e, nil
}

// BlobStore returns the media store backing this file manager (nil-safe).
func (m *Manager) BlobStore() media.Store {
	if m == nil {
		return nil
	}
	return m.blobs
}

// PutHandle records a working-tree entry pointing at an existing blob
// handle — no bytes move (the tree IS handles: rollback restores a commit's
// tree by re-recording its handles). The handle format is validated and its
// existence probed so a typo fails here instead of at checkout
// materialization. Size is unknown without reading bytes and stays 0 —
// manifests treat size as informational and consumers read by handle.
func (m *Manager) PutHandle(ctx context.Context, scope, project, p, handle, mime string) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	return m.putHandle(ctx, scope, project, p, handle, mime, 0, nil)
}

// DeltaAdd describes one file to create or update in an atomic ApplyDelta commit.
type DeltaAdd struct {
	Path   string
	Handle string
	MIME   string
	Size   int64
	Exec   bool
}

// DeltaSkip records a delta path that was intentionally skipped (e.g. write_back
// or tenant storage cap) rather than applied.
type DeltaSkip struct {
	Path   string
	Reason string
}

// DeltaOptions configures an atomic remote-worker working-tree commit.
type DeltaOptions struct {
	BaseRevisions map[string]int64
	Deleted       []string
	Added         []DeltaAdd
	MaxFiles      int
	MaxBytes      int64
}

// DeltaResult summarizes what ApplyDelta committed, skipped, or rejected as CAS conflicts.
type DeltaResult struct {
	Changed        []string
	Deleted        []string
	Conflicts      []string
	Skipped        []DeltaSkip
	ChangedHandles []string
}

// ApplyDelta atomically verifies BaseRevisions on both deletions and additions,
// enforces write_back limits and tenant storage caps, and commits the entire
// delta inside one database transaction (when supported by the runtime store).
//
// If a hard error occurs (missing blob handle, invalid path, DB failure) or
// the post-delta handle set exceeds the tenant storage quota, zero deletions
// or upserts are committed—preventing partial deletion on a failed commit.
func (m *Manager) ApplyDelta(ctx context.Context, scope, project string, opts DeltaOptions) (*DeltaResult, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	res := &DeltaResult{
		Changed:   []string{},
		Deleted:   []string{},
		Conflicts: []string{},
		Skipped:   []DeltaSkip{},
	}
	if len(opts.Deleted) == 0 && len(opts.Added) == 0 {
		return res, nil
	}

	// Phase 1 (outside SQL transaction): validate paths, probe blob handles,
	// and resolve storage cap + external media handles so no S3 or external DB
	// calls happen while holding a transaction open.
	for _, dp := range opts.Deleted {
		if err := validPath(dp); err != nil {
			return nil, err
		}
	}
	resolvedAdds := make([]DeltaAdd, 0, len(opts.Added))
	probed := make(map[string]int64, len(opts.Added))
	for _, a := range opts.Added {
		if err := validPath(a.Path); err != nil {
			return nil, err
		}
		if sz, ok := probed[a.Handle]; ok {
			if sz > a.Size {
				a.Size = sz
			}
		} else {
			storeSz, err := m.checkHandleScoped(ctx, scope, a.Handle)
			if err != nil {
				return nil, err
			}
			sz := a.Size
			if storeSz > sz {
				sz = storeSz
			}
			if sz <= 0 {
				sz = m.resolveHandleSizeScoped(scope, a.Handle)
			}
			if sz < 0 {
				sz = 0
			}
			probed[a.Handle] = sz
			a.Size = sz
		}
		resolvedAdds = append(resolvedAdds, a)
	}

	var capBytes int64
	var preExtra map[string]int64
	if m.maxScopeBytes != nil && scope != "" {
		c, err := m.maxScopeBytes(ctx, scope)
		if err != nil {
			return nil, err
		}
		capBytes = c
		if capBytes > 0 && m.extraHandles != nil {
			tenantID, _ := m.scopePrefixesForTenant(scope)
			ex, err := m.extraHandles(ctx, tenantID)
			if err != nil {
				return nil, err
			}
			preExtra = ex
		}
	}
	var preExtraAll map[string]int64
	if m.maxTotalBytes > 0 && m.extraAllHandles != nil {
		ex, err := m.extraAllHandles(ctx)
		if err != nil {
			return nil, err
		}
		preExtraAll = ex
	}

	runBody := func(tx runtime.Rows) error {
		txm := *m
		txm.meta = tx

		entries, err := txm.List(ctx, scope, project, "")
		if err != nil {
			return err
		}
		curByPath := make(map[string]Entry, len(entries))
		for _, e := range entries {
			curByPath[e.Path] = e
		}

		var planDeletes []string
		excludeKeys := make(map[string]bool, len(opts.Deleted)+len(resolvedAdds))
		for _, delPath := range opts.Deleted {
			cur, exists := curByPath[delPath]
			if !exists {
				continue
			}
			baseRev, hadBase := opts.BaseRevisions[delPath]
			if !hadBase || cur.Revision != baseRev {
				res.Conflicts = append(res.Conflicts, delPath)
				continue
			}
			planDeletes = append(planDeletes, delPath)
			excludeKeys[treeKey(scope, project, delPath)] = true
		}

		type plannedUpsert struct {
			key   string
			entry Entry
		}
		var planAdds []plannedUpsert
		var totalAddBytes int64
		for _, a := range resolvedAdds {
			if opts.MaxFiles > 0 && len(planAdds) >= opts.MaxFiles {
				res.Skipped = append(res.Skipped, DeltaSkip{Path: a.Path, Reason: "write_back max_files exceeded"})
				continue
			}
			if opts.MaxBytes > 0 && totalAddBytes+a.Size > opts.MaxBytes {
				res.Skipped = append(res.Skipped, DeltaSkip{Path: a.Path, Reason: "write_back max_bytes exceeded"})
				continue
			}
			baseRev, hadBase := opts.BaseRevisions[a.Path]
			cur, exists := curByPath[a.Path]
			if exists {
				if !hadBase || cur.Revision != baseRev {
					res.Conflicts = append(res.Conflicts, a.Path)
					continue
				}
			} else if hadBase {
				res.Conflicts = append(res.Conflicts, a.Path)
				continue
			}
			var nextRev int64 = 1
			if exists {
				nextRev = cur.Revision + 1
			}
			key := treeKey(scope, project, a.Path)
			planAdds = append(planAdds, plannedUpsert{
				key: key,
				entry: Entry{
					Path:     a.Path,
					Handle:   a.Handle,
					MIME:     a.MIME,
					Size:     a.Size,
					Ts:       txm.now().Unix(),
					Revision: nextRev,
					Exec:     a.Exec,
				},
			})
			excludeKeys[key] = true
			totalAddBytes += a.Size
		}

		// Atomic tenant storage-quota check across the entire post-delta working tree
		// BEFORE mutating any row: if the batch exceeds the cap, abort without
		// deleting files #1..#N.
		if capBytes > 0 && len(planAdds) > 0 {
			handles, err := txm.collectScopeHandlesExcluding(ctx, scope, excludeKeys, preExtra)
			if err != nil {
				return err
			}
			for _, u := range planAdds {
				if cur, ok := handles[u.entry.Handle]; !ok || u.entry.Size > cur {
					handles[u.entry.Handle] = u.entry.Size
				}
			}
			var total int64
			for _, sz := range handles {
				total += sz
			}
			if total > capBytes {
				for _, u := range planAdds {
					res.Skipped = append(res.Skipped, DeltaSkip{Path: u.entry.Path, Reason: "over the tenant's storage limit"})
				}
				sort.Strings(res.Conflicts)
				return nil
			}
		}
		if m.maxTotalBytes > 0 && len(planAdds) > 0 {
			handles, err := txm.collectAllHandlesExcluding(ctx, excludeKeys, true, preExtraAll)
			if err != nil {
				return err
			}
			for _, u := range planAdds {
				if cur, ok := handles[u.entry.Handle]; !ok || u.entry.Size > cur {
					handles[u.entry.Handle] = u.entry.Size
				}
			}
			var total int64
			for _, sz := range handles {
				total += sz
			}
			if total > m.maxTotalBytes {
				for _, u := range planAdds {
					res.Skipped = append(res.Skipped, DeltaSkip{Path: u.entry.Path, Reason: "over the runtime's storage limit"})
				}
				sort.Strings(res.Conflicts)
				return nil
			}
		}

		for _, delPath := range planDeletes {
			if err := txm.meta.DeleteRow(ctx, treeKey(scope, project, delPath)); err != nil {
				return err
			}
			res.Deleted = append(res.Deleted, delPath)
		}
		for _, u := range planAdds {
			if err := txm.putJSON(ctx, u.key, &u.entry, time.Time{}); err != nil {
				return err
			}
			res.Changed = append(res.Changed, u.entry.Path)
			res.ChangedHandles = append(res.ChangedHandles, u.entry.Handle)
		}
		sort.Strings(res.Changed)
		sort.Strings(res.Deleted)
		sort.Strings(res.Conflicts)
		return nil
	}

	if txStore, ok := m.meta.(runtime.TransactionalRows); ok {
		if err := txStore.WithRowsTx(ctx, runBody); err != nil {
			return nil, err
		}
		return res, nil
	}
	if err := runBody(m.meta); err != nil {
		return nil, err
	}
	return res, nil
}

// PutHandleFile records a working-tree entry pointing at an existing blob
// handle with explicit size and executable metadata (used by remote workers
// committing delta outputs).
func (m *Manager) PutHandleFile(ctx context.Context, scope, project, p, handle, mime string, size int64, exec bool) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	return m.putHandle(ctx, scope, project, p, handle, mime, size, &exec)
}

func (m *Manager) putHandle(ctx context.Context, scope, project, p, handle, mime string, size int64, exec *bool) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	if err := validPath(p); err != nil {
		return nil, err
	}
	storeSz, err := m.checkHandleScoped(ctx, scope, handle)
	if err != nil {
		return nil, err
	}
	if size <= 0 {
		size = storeSz
	}
	if size <= 0 {
		size = m.resolveHandleSizeScoped(scope, handle)
	}
	key := treeKey(scope, project, p)
	if err := m.checkQuota(ctx, scope, key, handle, size); err != nil {
		return nil, err
	}
	var rev int64 = 1
	executable := false
	if prev, ok, err := m.getTree(ctx, scope, project, p); err != nil {
		return nil, err
	} else if ok {
		rev = prev.Revision + 1
		executable = prev.Exec
	}
	if exec != nil {
		executable = *exec
	}
	if size < 0 {
		size = 0
	}
	e := &Entry{Path: p, Handle: handle, MIME: mime, Size: size, Ts: m.now().Unix(), Revision: rev, Exec: executable}
	if err := m.putJSON(ctx, key, e, time.Time{}); err != nil {
		return nil, err
	}
	return e, nil
}

// ScratchPutHandle is PutHandle for the per-session scratch space.
func (m *Manager) ScratchPutHandle(ctx context.Context, owner, name, handle, mime string) (*Entry, error) {
	return m.ScratchPutHandleScoped(ctx, "", owner, name, handle, mime)
}

// ScratchPutHandleScoped records a scratch handle attributed to scope.
func (m *Manager) ScratchPutHandleScoped(ctx context.Context, scope, owner, name, handle, mime string) (*Entry, error) {
	if err := validPath(name); err != nil {
		return nil, err
	}
	storeSz, err := m.checkHandleScoped(ctx, scope, handle)
	if err != nil {
		return nil, err
	}
	sz := storeSz
	if sz <= 0 {
		sz = m.resolveHandleSizeScoped(scope, handle)
	}
	key := scratchKey(owner, name)
	if err := m.checkQuota(ctx, scope, key, handle, sz); err != nil {
		return nil, err
	}
	var rev int64 = 1
	if prev, err := m.ScratchGet(ctx, owner, name); err == nil {
		rev = prev.Revision + 1
	}
	var exp time.Time
	if m.ttl > 0 {
		exp = m.now().Add(m.ttl)
	}
	e := &Entry{Path: name, Handle: handle, Size: sz, MIME: mime, Ts: m.now().Unix(), Revision: rev, Scope: scope}
	if err := m.putJSON(ctx, key, e, exp); err != nil {
		return nil, err
	}
	return e, nil
}

// checkHandleScoped validates the handle format and probes that the blob exists
// in the store resolved for scope, preferring BlobSizer (HEAD) over a body read.
func (m *Manager) checkHandleScoped(ctx context.Context, scope, handle string) (int64, error) {
	if !media.ValidHandle(handle) {
		return 0, fmt.Errorf("%w: malformed handle %q", ErrBadPath, handle)
	}
	st := m.storeFor(scope)
	if st == nil {
		return 0, fmt.Errorf("files: handle %s not found in blob store: unavailable", handle)
	}
	if sizer, ok := st.(media.BlobSizer); ok {
		sz, err := sizer.BlobSize(handle)
		if err != nil {
			return 0, fmt.Errorf("files: handle %s not found in blob store: %w", handle, err)
		}
		return sz, nil
	}
	// Fallback for stores without BlobSizer: probe with a small read.
	if _, err := st.ReadAll(handle, 512); err != nil && !errors.Is(err, media.ErrExceedsLimit) {
		return 0, fmt.Errorf("files: handle %s not found in blob store: %w", handle, err)
	}
	return 0, nil
}

// Get returns the working-tree entry for one path (handle + metadata; never
// bytes).
func (m *Manager) Get(ctx context.Context, scope, project, p string) (*Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	if err := validPath(p); err != nil {
		return nil, err
	}
	e, ok, err := m.getTree(ctx, scope, project, p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, p)
	}
	return e, nil
}

// Projects lists the project names present in a scope. A project is not a
// registry entity — it comes into existence when something is written under its
// name — so enumerating is a key scan with the project segment extracted. The
// scope is the caller's ("user:<uuid>" or "agent:<name>"); a caller can never
// discover another scope's projects.
func (m *Manager) Projects(ctx context.Context, scope string) ([]string, error) {
	if scope == "" {
		return nil, errors.New("files: scope is required")
	}
	prefix := allTreePrefix + scope + "|"
	rows, err := m.meta.ListRows(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("files: list projects: %w", err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		rest := strings.TrimPrefix(r.Key, prefix)
		// A tree key is "<project>|<path>": everything up to the first
		// separator is the project.
		if i := strings.Index(rest, "|"); i > 0 {
			seen[rest[:i]] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

// List returns working-tree entries under a path prefix ("" = the whole
// tree), sorted by path. A prefix is a path fragment, not a stored path:
// trailing slashes are tolerated ("src/" ≡ "src").
func (m *Manager) List(ctx context.Context, scope, project, prefix string) ([]Entry, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	dirOnly := strings.HasSuffix(prefix, "/")
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix != "" {
		if err := validPath(prefix); err != nil {
			return nil, err
		}
	}
	queryPrefix := treePrefix(scope, project, prefix)
	if dirOnly && prefix != "" {
		queryPrefix += "/"
	}
	rows, err := m.meta.ListRows(ctx, queryPrefix)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		var e Entry
		if err := json.Unmarshal([]byte(r.Value), &e); err != nil {
			return nil, fmt.Errorf("files: corrupt tree record %q: %w", r.Key, err)
		}
		if prefix != "" && !dirOnly && e.Path != prefix && !strings.HasPrefix(e.Path, prefix+"/") {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// Delete removes one working-tree entry (the blob itself is content-addressed
// and may be shared — it is never deleted here).
func (m *Manager) Delete(ctx context.Context, scope, project, p string) error {
	if strings.Contains(project, "|") {
		return fmt.Errorf("invalid project name")
	}
	if err := validPath(p); err != nil {
		return err
	}
	return m.meta.DeleteRow(ctx, treeKey(scope, project, p))
}

// Commit snapshots the current working tree as a new commit and moves ref to
// it. The parent is the commit ref currently points at (empty for the first
// commit) — the parent chain is the history. Returns the new commit.
func (m *Manager) Commit(ctx context.Context, scope, project, ref, message string) (*Commit, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	if ref == "" || strings.ContainsAny(ref, "|\x00") {
		return nil, fmt.Errorf("%w: invalid ref %q", ErrBadPath, ref)
	}
	entries, err := m.List(ctx, scope, project, "")
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("cannot commit an empty tree")
	}
	c := &Commit{
		ID:      newID(),
		Ts:      m.now().Unix(),
		Message: message,
		Tree:    make(map[string]string, len(entries)),
		Sizes:   make(map[string]int64, len(entries)),
	}
	for _, e := range entries {
		c.Tree[e.Path] = e.Handle
		if e.Size > 0 {
			c.Sizes[e.Handle] = e.Size
		}
		if e.Exec {
			if c.Exec == nil {
				c.Exec = map[string]bool{}
			}
			c.Exec[e.Path] = true
		}
	}
	if prev, ok, err := m.meta.GetRow(ctx, refKey(scope, project, ref)); err != nil {
		return nil, err
	} else if ok {
		c.Parent = jsonString(prev.Value)
	}
	if err := m.putJSON(ctx, commitKey(scope, project, c.ID), c, time.Time{}); err != nil {
		return nil, err
	}
	if err := m.putJSON(ctx, refKey(scope, project, ref), c.ID, time.Time{}); err != nil {
		return nil, err
	}
	return c, nil
}

// Checkout resolves a ref name or a commit id to a manifest. A ref resolves
// through the ref record; anything else must be a commit id. Missing targets
// are ErrNotFound, so a loop can distinguish "no such ref" from empty trees.
func (m *Manager) Checkout(ctx context.Context, scope, project, target string) (*Manifest, error) {
	if strings.Contains(project, "|") {
		return nil, fmt.Errorf("invalid project name")
	}
	id := target
	if row, ok, err := m.meta.GetRow(ctx, refKey(scope, project, target)); err != nil {
		return nil, err
	} else if ok {
		id = jsonString(row.Value)
	}
	row, ok, err := m.meta.GetRow(ctx, commitKey(scope, project, id))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: ref/commit %q", ErrNotFound, target)
	}
	var c Commit
	if err := json.Unmarshal([]byte(row.Value), &c); err != nil {
		return nil, fmt.Errorf("files: corrupt commit %q: %w", id, err)
	}
	// Sizes come from the working tree when the path still exists; a file
	// deleted since the commit reports size 0 (the handle is still valid —
	// content-addressed blobs are never removed).
	paths := make([]string, 0, len(c.Tree))
	for p := range c.Tree {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	files := make([]Entry, 0, len(paths))
	for _, p := range paths {
		e := Entry{Path: p, Handle: c.Tree[p], Exec: c.Exec[p]}
		if cur, ok, err := m.getTree(ctx, scope, project, p); err == nil && ok && cur.Handle == e.Handle {
			e.Size = cur.Size
			e.MIME = cur.MIME
		}
		files = append(files, e)
	}
	return &Manifest{Commit: c, Files: files}, nil
}

// ScratchPut writes one named scratch record for an owner session.
func (m *Manager) ScratchPut(ctx context.Context, owner, name string, r io.Reader, mime string) (*Entry, error) {
	return m.ScratchPutScoped(ctx, "", owner, name, r, mime)
}

// ScratchPutScoped writes a named scratch record attributed to scope.
func (m *Manager) ScratchPutScoped(ctx context.Context, scope, owner, name string, r io.Reader, mime string) (*Entry, error) {
	if err := validPath(name); err != nil {
		return nil, err
	}
	ref, err := m.storeFor(scope).Put(r, mime, media.Policy{Allow: []string{"*"}, MaxBytes: m.maxBytes})
	if err != nil {
		return nil, err
	}
	key := scratchKey(owner, name)
	if err := m.checkQuota(ctx, scope, key, ref.Handle, ref.Size); err != nil {
		return nil, err
	}
	var rev int64 = 1
	if prev, err := m.ScratchGet(ctx, owner, name); err == nil {
		rev = prev.Revision + 1
	}
	e := &Entry{Path: name, Handle: ref.Handle, Size: ref.Size, MIME: mime, Ts: m.now().Unix(), Revision: rev, Scope: scope}
	var exp time.Time
	if m.ttl > 0 {
		exp = m.now().Add(m.ttl)
	}
	if err := m.putJSON(ctx, key, e, exp); err != nil {
		return nil, err
	}
	return e, nil
}

// ScratchGet returns a scratch record, honoring TTL lazily: an expired record
// is deleted and reported as ErrNotFound.
func (m *Manager) ScratchGet(ctx context.Context, owner, name string) (*Entry, error) {
	if err := validPath(name); err != nil {
		return nil, err
	}
	row, ok, err := m.meta.GetRow(ctx, scratchKey(owner, name))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: scratch %q", ErrNotFound, name)
	}
	var e Entry
	if err := json.Unmarshal([]byte(row.Value), &e); err != nil {
		return nil, fmt.Errorf("files: corrupt scratch record: %w", err)
	}
	return &e, nil
}

// ScratchList returns one owner's live scratch records, sorted by name.
func (m *Manager) ScratchList(ctx context.Context, owner string) ([]Entry, error) {
	rows, err := m.meta.ListRows(ctx, "s|"+owner+"|")
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		var e Entry
		if err := json.Unmarshal([]byte(r.Value), &e); err != nil {
			return nil, fmt.Errorf("files: corrupt scratch record %q: %w", r.Key, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// SweepScratch deletes expired scratch rows (all owners) and returns the count.
func (m *Manager) SweepScratch(ctx context.Context) (int, error) {
	return m.meta.SweepExpired(ctx)
}

// MaxFileBytes returns the per-file ceiling engine consumers (checkout
// materialization, scratch mounts) apply when reading blobs back.
func (m *Manager) MaxFileBytes() int64 { return m.maxBytes }

// GC is a mark-sweep over the blob store. The live set is every handle
// referenced by files_meta: working-tree records, every commit's tree
// (rollback must keep old commits' blobs alive — sweeping them would defeat
// checkout), and scratch records. Unreferenced blobs older than grace are
// deleted; a grace of zero sweeps regardless of age (the boot wiring only
// ever passes positive values; zero/negative is for tests and forced
// operator sweeps). The put write order is blob-then-metadata, so anything
// younger than the grace is referenced or mid-transaction — the grace window
// is what makes marking safe without locking. Returns (live, swept).
func (m *Manager) GC(ctx context.Context, grace time.Duration) (int, int, error) {
	live, err := m.liveHandles(ctx)
	if err != nil {
		return 0, 0, err
	}
	defaultStore := media.UnwrapDefault(m.blobs)
	if defaultStore == nil {
		return len(live), 0, nil
	}
	blobs, err := defaultStore.List()
	if err != nil {
		return 0, 0, err
	}
	swept := 0
	cutoff := m.now().Add(-grace)
	for _, b := range blobs {
		if live[b.Handle] {
			continue
		}
		if grace > 0 && b.ModTime.After(cutoff) {
			continue // too young: referenced or mid-transaction
		}
		if err := defaultStore.Delete(b.Handle); err != nil {
			return len(live), swept, err
		}
		swept++
	}
	return len(live), swept, nil
}

// LiveHandles returns every blob handle currently referenced by files_meta
// (working trees, commits, and active scratch entries), for unified blob GC.
func (m *Manager) LiveHandles(ctx context.Context) (map[string]bool, error) {
	return m.liveHandles(ctx)
}

// liveHandles collects every blob handle referenced by files_meta: tree
// records (t|), commit trees (c|), and scratch records (s|).
func (m *Manager) liveHandles(ctx context.Context) (map[string]bool, error) {
	live := map[string]bool{}
	for _, prefix := range []string{"t|", "c|", "s|"} {
		rows, err := m.meta.ListRows(ctx, prefix)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			switch r.Key[0] {
			case 't', 's':
				var e Entry
				if err := json.Unmarshal([]byte(r.Value), &e); err != nil {
					return nil, fmt.Errorf("files: corrupt record %q: %w", r.Key, err)
				}
				live[e.Handle] = true
			case 'c':
				var c Commit
				if err := json.Unmarshal([]byte(r.Value), &c); err != nil {
					return nil, fmt.Errorf("files: corrupt commit %q: %w", r.Key, err)
				}
				for _, h := range c.Tree {
					live[h] = true
				}
			}
		}
	}
	return live, nil
}

func (m *Manager) resolveHandleSizeScoped(scope, handle string) int64 {
	if m == nil || m.blobs == nil || !media.ValidHandle(handle) {
		return 0
	}
	st := m.storeFor(scope)
	if st == nil {
		return 0
	}
	sz, err := media.ResolveBlobSize(st, handle)
	if err != nil || sz < 0 {
		return 0
	}
	return sz
}

func (m *Manager) scopePrefixesForTenant(scope string) (tenantID string, scopes []string) {
	tenantID = TenantFromScope(scope)
	if tenantID == "" {
		return "", []string{scope}
	}
	if strings.HasPrefix(tenantID, "cell:") {
		return tenantID, []string{"user:" + tenantID, tenantID, "agent:" + tenantID + "/"}
	}
	return tenantID, []string{"user:" + tenantID}
}

func (m *Manager) collectScopeHandles(ctx context.Context, scope, excludingKey string) (map[string]int64, error) {
	var excludeKeys map[string]bool
	if excludingKey != "" {
		excludeKeys = map[string]bool{excludingKey: true}
	}
	return m.collectScopeHandlesExcluding(ctx, scope, excludeKeys, nil)
}

func (m *Manager) collectScopeHandlesExcluding(ctx context.Context, scope string, excludeKeys map[string]bool, preExtra map[string]int64) (map[string]int64, error) {
	handles := map[string]int64{}
	if m == nil || scope == "" {
		return handles, nil
	}
	tenantID, matchScopes := m.scopePrefixesForTenant(scope)
	matchesScope := func(sc string) bool {
		for _, ms := range matchScopes {
			if strings.HasSuffix(ms, "/") {
				if strings.HasPrefix(sc, ms) {
					return true
				}
			} else if sc == ms {
				return true
			}
		}
		return false
	}
	for _, pfxKind := range []string{"t|", "c|"} {
		for _, ms := range matchScopes {
			prefix := pfxKind + ms
			if !strings.HasSuffix(ms, "/") {
				prefix += "|"
			}
			rows, err := m.meta.ListRows(ctx, prefix)
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				if excludeKeys[r.Key] {
					continue
				}
				if pfxKind == "t|" {
					var e Entry
					if json.Unmarshal([]byte(r.Value), &e) == nil && media.ValidHandle(e.Handle) {
						sz := e.Size
						if sz <= 0 {
							sz = m.resolveHandleSizeScoped(scope, e.Handle)
						}
						if cur, ok := handles[e.Handle]; !ok || sz > cur {
							handles[e.Handle] = sz
						}
					}
				} else {
					var c Commit
					if json.Unmarshal([]byte(r.Value), &c) == nil {
						for _, h := range c.Tree {
							if !media.ValidHandle(h) {
								continue
							}
							sz := c.Sizes[h]
							if sz <= 0 {
								sz = handles[h]
							}
							if sz <= 0 {
								sz = m.resolveHandleSizeScoped(scope, h)
							}
							if cur, ok := handles[h]; !ok || sz > cur {
								handles[h] = sz
							}
						}
					}
				}
			}
		}
	}
	sRows, err := m.meta.ListRows(ctx, "s|")
	if err != nil {
		return nil, err
	}
	for _, r := range sRows {
		if excludeKeys[r.Key] {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(r.Value), &e) == nil && matchesScope(e.Scope) && media.ValidHandle(e.Handle) {
			sz := e.Size
			if sz <= 0 {
				sz = m.resolveHandleSizeScoped(scope, e.Handle)
			}
			if cur, ok := handles[e.Handle]; !ok || sz > cur {
				handles[e.Handle] = sz
			}
		}
	}
	extra := preExtra
	if extra == nil && m.extraHandles != nil {
		var err error
		extra, err = m.extraHandles(ctx, tenantID)
		if err != nil {
			return nil, err
		}
	}
	for h, sz := range extra {
		if !media.ValidHandle(h) {
			continue
		}
		if sz <= 0 {
			sz = handles[h]
		}
		if sz <= 0 {
			sz = m.resolveHandleSizeScoped(scope, h)
		}
		if cur, ok := handles[h]; !ok || sz > cur {
			handles[h] = sz
		}
	}
	return handles, nil
}

// ScopeHandles returns the deduplicated live handle->size map owned by scope
// (including commits, working trees, and scoped scratch entries).
func (m *Manager) ScopeHandles(ctx context.Context, scope string) (map[string]int64, error) {
	return m.collectScopeHandles(ctx, scope, "")
}

// AllTenantHandles scans working trees, commits, and scratch entries once and
// returns unique handle->size maps grouped by canonical tenant ID.
func (m *Manager) AllTenantHandles(ctx context.Context) (map[string]map[string]int64, error) {
	out := map[string]map[string]int64{}
	if m == nil {
		return out, nil
	}
	resolved := map[string]int64{}
	sizeOf := func(tid, h string, hint int64) int64 {
		if hint > 0 {
			resolved[h] = hint
			return hint
		}
		if v, ok := resolved[h]; ok {
			return v
		}
		v := m.resolveHandleSizeScoped(tid, h)
		resolved[h] = v
		return v
	}
	addHandle := func(tid, h string, hint int64) {
		if tid == "" || !media.ValidHandle(h) {
			return
		}
		bucket := out[tid]
		if bucket == nil {
			bucket = map[string]int64{}
			out[tid] = bucket
		}
		sz := sizeOf(tid, h, hint)
		if cur, ok := bucket[h]; !ok || sz > cur {
			bucket[h] = sz
		}
	}
	keyScope := func(key string) string {
		// Key format: "<kind>|<scope>|<project>|..."
		rest := key[2:]
		if i := strings.IndexByte(rest, '|'); i > 0 {
			return rest[:i]
		}
		return ""
	}
	for _, prefix := range []string{"t|", "c|", "s|"} {
		rows, err := m.meta.ListRows(ctx, prefix)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			switch r.Key[0] {
			case 't':
				tid := TenantFromScope(keyScope(r.Key))
				if tid == "" {
					continue
				}
				var e Entry
				if json.Unmarshal([]byte(r.Value), &e) == nil {
					addHandle(tid, e.Handle, e.Size)
				}
			case 'c':
				tid := TenantFromScope(keyScope(r.Key))
				if tid == "" {
					continue
				}
				var c Commit
				if json.Unmarshal([]byte(r.Value), &c) == nil {
					for _, h := range c.Tree {
						addHandle(tid, h, c.Sizes[h])
					}
				}
			case 's':
				var e Entry
				if json.Unmarshal([]byte(r.Value), &e) == nil {
					tid := TenantFromScope(e.Scope)
					if tid != "" {
						addHandle(tid, e.Handle, e.Size)
					}
				}
			}
		}
	}
	return out, nil
}

// collectAllHandlesExcluding scans working trees, commits, and scratch entries
// across all scopes (including untenanted agent:* scopes), deduplicated by
// handle. When includeExtra is true, preExtra (or m.extraAllHandles) is merged.
func (m *Manager) collectAllHandlesExcluding(ctx context.Context, excludeKeys map[string]bool, includeExtra bool, preExtra map[string]int64) (map[string]int64, error) {
	handles := map[string]int64{}
	if m == nil {
		return handles, nil
	}
	resolved := map[string]int64{}
	sizeOf := func(rowScope, h string, hint int64) int64 {
		if hint > 0 {
			resolved[h] = hint
			return hint
		}
		if v, ok := resolved[h]; ok {
			return v
		}
		v := m.resolveHandleSizeScoped(rowScope, h)
		if v > 0 {
			resolved[h] = v
		}
		return v
	}
	addHandle := func(rowScope, h string, hint int64) {
		if !media.ValidHandle(h) {
			return
		}
		sz := sizeOf(rowScope, h, hint)
		if cur, ok := handles[h]; !ok || sz > cur {
			handles[h] = sz
		}
	}
	keyScope := func(key string) string {
		// Key format: "<kind>|<scope>|<project>|..."
		rest := key[2:]
		if i := strings.IndexByte(rest, '|'); i > 0 {
			return rest[:i]
		}
		return ""
	}
	for _, prefix := range []string{"t|", "c|", "s|"} {
		rows, err := m.meta.ListRows(ctx, prefix)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if excludeKeys[r.Key] {
				continue
			}
			switch r.Key[0] {
			case 't':
				rowScope := keyScope(r.Key)
				var e Entry
				if json.Unmarshal([]byte(r.Value), &e) == nil {
					addHandle(rowScope, e.Handle, e.Size)
				}
			case 'c':
				rowScope := keyScope(r.Key)
				var c Commit
				if json.Unmarshal([]byte(r.Value), &c) == nil {
					for _, h := range c.Tree {
						addHandle(rowScope, h, c.Sizes[h])
					}
				}
			case 's':
				var e Entry
				if json.Unmarshal([]byte(r.Value), &e) == nil {
					addHandle(e.Scope, e.Handle, e.Size)
				}
			}
		}
	}
	if includeExtra {
		extra := preExtra
		if extra == nil && m.extraAllHandles != nil {
			var err error
			extra, err = m.extraAllHandles(ctx)
			if err != nil {
				return nil, err
			}
		}
		for h, sz := range extra {
			if !media.ValidHandle(h) {
				continue
			}
			if sz <= 0 {
				sz = handles[h]
			}
			if sz <= 0 {
				sz = m.resolveHandleSizeScoped("", h)
			}
			if cur, ok := handles[h]; !ok || sz > cur {
				handles[h] = sz
			}
		}
	}
	return handles, nil
}

// AllHandles scans working trees, commits, and scratch entries across all scopes
// (including untenanted agent:* scopes) and returns deduplicated handle->size.
func (m *Manager) AllHandles(ctx context.Context) (map[string]int64, error) {
	return m.collectAllHandlesExcluding(ctx, nil, false, nil)
}

func (m *Manager) checkQuota(ctx context.Context, scope, excludingKey, newHandle string, newSize int64) error {
	if m == nil {
		return nil
	}
	if m.maxScopeBytes != nil && scope != "" {
		capBytes, err := m.maxScopeBytes(ctx, scope)
		if err != nil {
			return err
		}
		if capBytes > 0 {
			handles, err := m.collectScopeHandles(ctx, scope, excludingKey)
			if err != nil {
				return err
			}
			if cur, ok := handles[newHandle]; !ok || newSize > cur {
				handles[newHandle] = newSize
			}
			var total int64
			for _, sz := range handles {
				total += sz
			}
			if total > capBytes {
				return fmt.Errorf("%w: %d bytes would exceed tenant storage cap of %d bytes", ErrStorageQuota, total, capBytes)
			}
		}
	}
	if m.maxTotalBytes > 0 {
		var excludeKeys map[string]bool
		if excludingKey != "" {
			excludeKeys = map[string]bool{excludingKey: true}
		}
		handles, err := m.collectAllHandlesExcluding(ctx, excludeKeys, true, nil)
		if err != nil {
			return err
		}
		if cur, ok := handles[newHandle]; !ok || newSize > cur {
			handles[newHandle] = newSize
		}
		var total int64
		for _, sz := range handles {
			total += sz
		}
		if total > m.maxTotalBytes {
			return fmt.Errorf("%w: %d bytes would exceed runtime storage cap of %d bytes", ErrStorageQuota, total, m.maxTotalBytes)
		}
	}
	return nil
}

// ReadBlobScoped materializes blob bytes engine-side using the store resolved
// for scope.
func (m *Manager) ReadBlobScoped(ctx context.Context, scope, handle string, limit int64) ([]byte, error) {
	st := m.storeFor(scope)
	if st == nil {
		return nil, errors.New("files: blob store unavailable")
	}
	return st.ReadAll(handle, limit)
}

// ReadBlob materializes blob bytes engine-side (checkout, shell mounts,
// fetch save_to). Loops never see this — it exists for engine consumers.
func (m *Manager) ReadBlob(ctx context.Context, handle string, limit int64) ([]byte, error) {
	return m.ReadBlobScoped(ctx, media.ScopeFromContext(ctx), handle, limit)
}

// --- helpers -----------------------------------------------------------------

func (m *Manager) getTree(ctx context.Context, scope, project, p string) (*Entry, bool, error) {
	if strings.Contains(project, "|") {
		return nil, false, fmt.Errorf("invalid project name")
	}
	row, ok, err := m.meta.GetRow(ctx, treeKey(scope, project, p))
	if err != nil || !ok {
		return nil, ok, err
	}
	var e Entry
	if err := json.Unmarshal([]byte(row.Value), &e); err != nil {
		return nil, false, fmt.Errorf("files: corrupt tree record %q: %w", row.Key, err)
	}
	return &e, true, nil
}

func (m *Manager) putJSON(ctx context.Context, key string, v any, exp time.Time) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return m.meta.PutRow(ctx, key, string(b), exp)
}

// newID mints a commit id: nanos + random suffix, unique per process run and
// collision-safe across restarts for any realistic commit rate.
func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d-%s", time.Now().UnixNano(), hex.EncodeToString(b[:]))
}

// jsonString unmarshals a stored JSON string value (ref records hold a bare
// commit id string).
func jsonString(s string) string {
	var v string
	_ = json.Unmarshal([]byte(s), &v)
	return v
}

// DeleteCellMetadata removes only this cell's names and snapshots. Content
// blobs can be shared and remain under the normal garbage collector.
func (m *Manager) DeleteCellMetadata(ctx context.Context, id string) error {
	if m == nil {
		return nil
	}
	if id == "" || strings.ContainsAny(id, "/|") {
		return errors.New("invalid cell id")
	}
	tenant := "cell:" + id
	for _, kind := range []string{"t|", "r|", "c|", "s|"} {
		prefixes := []string{kind + tenant + "|", kind + tenant + "/", kind + "agent:" + tenant + "/", kind + "user:" + tenant + "|"}
		if kind == "s|" {
			prefixes = []string{kind}
		}
		for _, prefix := range prefixes {
			rows, err := m.meta.ListRows(ctx, prefix)
			if err != nil {
				return err
			}
			for _, row := range rows {
				if !strings.HasPrefix(row.Key, prefix) {
					continue
				}
				scope, _, ok := strings.Cut(strings.TrimPrefix(row.Key, kind), "|")
				if !ok {
					continue
				}
				if kind == "s|" {
					var e Entry
					if json.Unmarshal([]byte(row.Value), &e) != nil {
						continue
					}
					scope = e.Scope
				}
				if TenantFromScope(scope) != tenant {
					continue
				}
				if err := m.meta.DeleteRow(ctx, row.Key); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
