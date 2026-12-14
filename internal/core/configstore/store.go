// Package configstore stores and watches multi-file Sandclave configuration
// snapshots in SQLite or PostgreSQL so stateless regional instances converge on
// the active config epoch.
package configstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

const pgNotifyChannel = "config_epoch"

var ddl = []string{
	`CREATE TABLE IF NOT EXISTS config_head (
		id         INTEGER PRIMARY KEY,
		epoch      TEXT NOT NULL,
		updated_at BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS config_revisions (
		epoch      TEXT PRIMARY KEY,
		created_at BIGINT NOT NULL,
		author     TEXT NOT NULL DEFAULT '',
		summary    TEXT NOT NULL DEFAULT '',
		is_dir     INTEGER NOT NULL DEFAULT 1,
		entry_file TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS config_files (
		epoch   TEXT NOT NULL,
		path    TEXT NOT NULL,
		content TEXT NOT NULL,
		sha256  TEXT NOT NULL,
		PRIMARY KEY (epoch, path)
	)`,
}

// Store persists versioned configuration snapshots in storedb.
type Store struct {
	db           *storedb.DB
	target       string
	backend      string
	pollInterval time.Duration
	log          *slog.Logger
	now          func() time.Time
}

// Open opens or initializes the config store schema on target.
func Open(target string) (*Store, error) {
	db, err := storedb.Open(target)
	if err != nil {
		return nil, fmt.Errorf("configstore: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, stmt := range ddl {
		if err := db.ExecDDL(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configstore schema: %w", err)
		}
	}
	return &Store{
		db:           db,
		target:       target,
		backend:      storedb.BackendFor(target),
		pollInterval: 5 * time.Second,
		log:          slog.Default().With("module", "configstore"),
		now:          time.Now,
	}, nil
}

// SetPollInterval overrides the standby poll interval (used by tests).
func (s *Store) SetPollInterval(d time.Duration) {
	if d > 0 {
		s.pollInterval = d
	}
}

// Close closes the underlying storedb reference.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Head returns the active epoch metadata if one exists.
func (s *Store) Head(ctx context.Context) (epoch string, isDir bool, entryFile string, ok bool, err error) {
	var ep string
	err = s.db.QueryRow(ctx, `SELECT epoch FROM config_head WHERE id = 1`).Scan(&ep)
	if err == sql.ErrNoRows {
		return "", false, "", false, nil
	}
	if err != nil {
		return "", false, "", false, err
	}
	var dirFlag int
	err = s.db.QueryRow(ctx, `SELECT is_dir, entry_file FROM config_revisions WHERE epoch = ?`, ep).Scan(&dirFlag, &entryFile)
	if err == sql.ErrNoRows {
		return "", false, "", false, nil
	}
	if err != nil {
		return "", false, "", false, err
	}
	return ep, dirFlag != 0, entryFile, true, nil
}

// SeedFromSource imports initial config files when no epoch is active yet.
func (s *Store) SeedFromSource(ctx context.Context, srcPath, srcDir string) (epoch string, seeded bool, err error) {
	ep, _, _, ok, err := s.Head(ctx)
	if err != nil {
		return "", false, err
	}
	if ok && ep != "" {
		return ep, false, nil
	}
	if srcDir != "" {
		ep, err = s.PublishFromDir(ctx, srcDir, "", "seed", "initial config seed")
		return ep, err == nil, err
	}
	if srcPath != "" {
		ep, err = s.PublishFile(ctx, srcPath, "seed", "initial config seed")
		return ep, err == nil, err
	}
	return "", false, fmt.Errorf("configstore: no source path or directory to seed")
}

// PublishFile records a single-file config snapshot along with sibling asset
// subdirectories (loops, prompts, packages, plugins, studio, filters) as
// the new active epoch.
func (s *Store) PublishFile(ctx context.Context, filePath, author, summary string) (string, error) {
	base := filepath.Base(filePath)
	entries, err := collectSingleFileBundle(filepath.Dir(filePath), base)
	if err != nil {
		return "", err
	}
	return s.publishEntries(ctx, entries, false, base, author, summary)
}

func collectSingleFileBundle(dir, entryBase string) ([]fileEntry, error) {
	entryPath := filepath.Join(dir, entryBase)
	fi, err := os.Lstat(entryPath)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config symlink %q is unsupported", entryPath)
	}
	entryData, err := os.ReadFile(entryPath)
	if err != nil {
		return nil, err
	}
	out := []fileEntry{{relPath: entryBase, data: entryData}}
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return out, nil
	}
	for _, de := range dirEntries {
		name := de.Name()
		if strings.HasPrefix(name, ".") || name == "data" || name == "node_modules" || name == "backups" {
			continue
		}
		if de.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("config symlink %q is unsupported", filepath.Join(dir, name))
		}
		if !de.IsDir() {
			continue
		}
		subFiles, err := collectDirFiles(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		for _, f := range subFiles {
			f.relPath = filepath.ToSlash(filepath.Join(name, filepath.FromSlash(f.relPath)))
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].relPath < out[j].relPath })
	return out, nil
}

// PublishFromDir walks dir and records a multi-file config snapshot as the active epoch.
func (s *Store) PublishFromDir(ctx context.Context, dir, entryFile, author, summary string) (string, error) {
	entries, err := collectDirFiles(dir)
	if err != nil {
		return "", err
	}
	return s.publishEntries(ctx, entries, true, entryFile, author, summary)
}

type fileEntry struct {
	relPath string
	data    []byte
	sha     string
}

func collectDirFiles(root string) ([]fileEntry, error) {
	var out []fileEntry
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("config symlink %q is unsupported", path)
		}
		if path == root {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if name == "data" || name == "node_modules" || name == "backups" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".db") || strings.HasSuffix(name, ".db-wal") || strings.HasSuffix(name, ".db-shm") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out = append(out, fileEntry{
			relPath: filepath.ToSlash(rel),
			data:    data,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].relPath < out[j].relPath })
	return out, nil
}

func (s *Store) publishEntries(ctx context.Context, entries []fileEntry, isDir bool, entryFile, author, summary string) (string, error) {
	h := sha256.New()
	now := s.now().UnixMilli()
	for i := range entries {
		sum := sha256.Sum256(entries[i].data)
		entries[i].sha = hex.EncodeToString(sum[:])
		fmt.Fprintf(h, "%s:%s\n", entries[i].relPath, entries[i].sha)
	}
	fmt.Fprintf(h, "%t:%s:%d\n", isDir, entryFile, now)
	epoch := hex.EncodeToString(h.Sum(nil))[:16]

	dirInt := 0
	if isDir {
		dirInt = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("configstore begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO config_revisions (epoch, created_at, author, summary, is_dir, entry_file)
		VALUES (?, ?, ?, ?, ?, ?)`,
		epoch, now, author, summary, dirInt, entryFile); err != nil {
		return "", fmt.Errorf("configstore insert revision: %w", err)
	}
	for _, e := range entries {
		enc := base64.StdEncoding.EncodeToString(e.data)
		if _, err := tx.Exec(ctx, `
			INSERT INTO config_files (epoch, path, content, sha256)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (epoch, path) DO UPDATE SET content = excluded.content, sha256 = excluded.sha256`,
			epoch, e.relPath, enc, e.sha); err != nil {
			return "", fmt.Errorf("configstore insert file %q: %w", e.relPath, err)
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO config_head (id, epoch, updated_at) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET epoch = excluded.epoch, updated_at = excluded.updated_at`,
		epoch, now); err != nil {
		return "", fmt.Errorf("configstore update head: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("configstore commit: %w", err)
	}

	if s.backend == storedb.BackendPostgres {
		_, _ = s.db.Exec(ctx, `SELECT pg_notify(?, ?)`, pgNotifyChannel, epoch)
	}
	return epoch, nil
}

// Materialize writes the requested epoch (or current head if empty) into dstDir,
// removing stale files no longer present in the snapshot.
func (s *Store) Materialize(ctx context.Context, epoch, dstDir string) (isDir bool, entryPath string, resolvedEpoch string, err error) {
	if epoch == "" {
		ep, dFlag, ef, ok, herr := s.Head(ctx)
		if herr != nil {
			return false, "", "", herr
		}
		if !ok {
			return false, "", "", fmt.Errorf("configstore: no active config epoch")
		}
		isDir = dFlag
		resolvedEpoch = ep
		entryPath = ef
	} else {
		var dirFlag int
		var ef string
		err := s.db.QueryRow(ctx, `SELECT is_dir, entry_file FROM config_revisions WHERE epoch = ?`, epoch).Scan(&dirFlag, &ef)
		if err != nil {
			return false, "", "", fmt.Errorf("configstore load revision %q: %w", epoch, err)
		}
		isDir = dirFlag != 0
		resolvedEpoch = epoch
		entryPath = ef
	}

	rows, err := s.db.Query(ctx, `SELECT path, content FROM config_files WHERE epoch = ? ORDER BY path`, resolvedEpoch)
	if err != nil {
		return false, "", "", err
	}
	defer rows.Close()

	if entryPath != "" && !filepath.IsLocal(entryPath) {
		return false, "", "", fmt.Errorf("invalid config entry")
	}
	if err := os.MkdirAll(dstDir, 0750); err != nil {
		return false, "", "", err
	}
	root, err := os.OpenRoot(dstDir)
	if err != nil {
		return false, "", "", err
	}
	defer root.Close()
	keep := map[string]bool{}
	for rows.Next() {
		var rel, enc string
		if err := rows.Scan(&rel, &enc); err != nil {
			return false, "", "", err
		}
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return false, "", "", fmt.Errorf("configstore decode %q: %w", rel, err)
		}
		if !fs.ValidPath(rel) || !filepath.IsLocal(rel) || strings.Contains(rel, "\\") {
			return false, "", "", fmt.Errorf("invalid config path %q", rel)
		}
		full := filepath.FromSlash(rel)
		if err := root.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			return false, "", "", err
		}
		if err := root.WriteFile(full, raw, 0o600); err != nil {
			return false, "", "", err
		}
		keep[rel] = true
	}
	if err := rows.Err(); err != nil {
		return false, "", "", err
	}

	// Clean any stale files left in dstDir from earlier epochs.
	_ = filepath.WalkDir(dstDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || path == dstDir {
			return nil
		}
		rel, err := filepath.Rel(dstDir, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			return nil
		}
		if !keep[relSlash] {
			_ = os.Remove(path)
		}
		return nil
	})

	if !isDir && entryPath != "" {
		entryPath = filepath.Join(dstDir, filepath.FromSlash(entryPath))
	} else {
		entryPath = ""
	}
	return isDir, entryPath, resolvedEpoch, nil
}

// Watch observes active epoch changes (via dedicated Postgres LISTEN/NOTIFY +
// poll fallback, or poll on SQLite) until ctx is cancelled.
func (s *Store) Watch(ctx context.Context, initialEpoch string, onEpoch func(epoch string)) {
	last := initialEpoch
	notifyCh := make(chan string, 8)
	if s.backend == storedb.BackendPostgres {
		go s.listenPostgres(ctx, notifyCh)
	}
	check := func() {
		ep, _, _, ok, err := s.Head(ctx)
		if err != nil || !ok || ep == "" || ep == last {
			return
		}
		last = ep
		if onEpoch != nil {
			onEpoch(ep)
		}
	}
	tick := time.NewTicker(s.pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-notifyCh:
			check()
		case <-tick.C:
			check()
		}
	}
}

// listenPostgres opens ONE dedicated pgx connection outside storedb.DB's pool
// so LISTEN/NOTIFY never holds a pooled slot from maxOpenPostgres.
func (s *Store) listenPostgres(ctx context.Context, out chan<- string) {
	parsed, err := storedb.ParseTarget(s.target, storedb.BackendPostgres)
	if err != nil {
		return
	}
	for ctx.Err() == nil {
		conn, err := pgx.Connect(ctx, parsed.Address)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if _, err := conn.Exec(ctx, "LISTEN "+pgNotifyChannel); err != nil {
			_ = conn.Close(context.Background())
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for ctx.Err() == nil {
			n, err := conn.WaitForNotification(ctx)
			if err != nil {
				break
			}
			select {
			case out <- n.Payload:
			default:
			}
		}
		_ = conn.Close(context.Background())
	}
}
