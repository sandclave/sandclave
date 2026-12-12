package files

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/runtime"
)

const (
	// DefaultReadMaxBytes bounds one text read when max_bytes is omitted.
	DefaultReadMaxBytes int64 = 256 << 10 // 256 KiB
	// MaxReadBytes is the hard ceiling for one text read response.
	MaxReadBytes int64 = 1 << 20 // 1 MiB
	// MaxTextLoadBytes caps the blob size loaded into memory for line slicing or patching.
	MaxTextLoadBytes int64 = 4 << 20 // 4 MiB

	// DefaultGrepMaxMatches bounds matches returned when max_matches is omitted.
	DefaultGrepMaxMatches = 100
	// MaxGrepMatches is the hard ceiling on returned grep matches.
	MaxGrepMatches = 500
	// MaxGrepContextLines caps before/after context lines per grep match.
	MaxGrepContextLines = 5
	// MaxGrepFileBytes skips blobs larger than this during grep.
	MaxGrepFileBytes int64 = 1 << 20 // 1 MiB
	// MaxGrepTotalBytes caps cumulative blob bytes scanned in one grep call.
	MaxGrepTotalBytes int64 = 16 << 20 // 16 MiB
	// MaxGrepFiles caps the number of files inspected in one grep call.
	MaxGrepFiles = 1000
	// MaxGrepLineBytes caps one matched or context line returned by grep.
	MaxGrepLineBytes = 2048
)

var (
	// ErrBinaryFile is returned when a text op encounters NUL bytes or invalid UTF-8.
	ErrBinaryFile = errors.New("binary file")
	// ErrConflict is returned when an expected revision or concurrent write fails CAS.
	ErrConflict = errors.New("revision conflict")
	// ErrPatchFailed is returned when a patch edit cannot be uniquely applied.
	ErrPatchFailed = errors.New("patch failed")
	// ErrInvalidPattern is returned when a grep pattern is empty or invalid regex.
	ErrInvalidPattern = errors.New("invalid pattern")
)

// ReadTextOptions configures a bounded UTF-8 text read.
type ReadTextOptions struct {
	StartLine int
	EndLine   int
	Limit     int
	MaxBytes  int64
}

// ReadTextResult is the bounded UTF-8 slice returned by ReadText / ScratchReadText.
type ReadTextResult struct {
	Entry      *Entry `json:"entry"`
	Content    string `json:"content"`
	TotalLines int    `json:"total_lines"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	Truncated  bool   `json:"truncated"`
}

// GrepOptions configures a bounded UTF-8 search across project or scratch files.
type GrepOptions struct {
	Prefix       string
	Regex        bool
	IgnoreCase   bool
	MaxMatches   int
	ContextLines int
}

// GrepMatch is one matching line and optional surrounding context.
type GrepMatch struct {
	Path   string   `json:"path"`
	Line   int      `json:"line"`
	Column int      `json:"column"`
	Text   string   `json:"text"`
	Before []string `json:"before,omitempty"`
	After  []string `json:"after,omitempty"`
}

// GrepResult summarizes a project or scratch grep scan.
type GrepResult struct {
	Matches       []GrepMatch `json:"matches"`
	FilesScanned  int         `json:"files_scanned"`
	FilesMatched  int         `json:"files_matched"`
	Truncated     bool        `json:"truncated"`
	SkippedBinary int         `json:"skipped_binary"`
	SkippedLarge  int         `json:"skipped_large"`
}

// PatchEdit is one exact search-and-replace step in a Patch call.
type PatchEdit struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// PatchOptions configures an atomic multi-edit text patch with optional CAS.
type PatchOptions struct {
	Edits            []PatchEdit
	ExpectedRevision int64
}

// PatchResult reports the updated entry and replacement count after Patch.
type PatchResult struct {
	Entry            *Entry `json:"entry"`
	Replacements     int    `json:"replacements"`
	PreviousRevision int64  `json:"previous_revision"`
}

// ReadText reads a bounded UTF-8 slice of a working-tree file.
func (m *Manager) ReadText(ctx context.Context, scope, project, p string, opts ReadTextOptions) (*ReadTextResult, error) {
	e, err := m.Get(ctx, scope, project, p)
	if err != nil {
		return nil, err
	}
	return m.readTextEntry(ctx, scope, e, opts)
}

// ScratchReadText reads a bounded UTF-8 slice of a session scratch file.
func (m *Manager) ScratchReadText(ctx context.Context, owner, name string, opts ReadTextOptions) (*ReadTextResult, error) {
	e, err := m.ScratchGet(ctx, owner, name)
	if err != nil {
		return nil, err
	}
	return m.readTextEntry(ctx, e.Scope, e, opts)
}

func (m *Manager) readTextEntry(ctx context.Context, blobScope string, e *Entry, opts ReadTextOptions) (*ReadTextResult, error) {
	startLine := opts.StartLine
	if startLine <= 0 {
		startLine = 1
	}
	endLine := opts.EndLine
	if endLine > 0 && endLine < startLine {
		return nil, fmt.Errorf("files: end_line (%d) must be >= start_line (%d)", endLine, startLine)
	}
	if endLine <= 0 && opts.Limit > 0 {
		endLine = startLine + opts.Limit - 1
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultReadMaxBytes
	}
	if maxBytes > MaxReadBytes {
		maxBytes = MaxReadBytes
	}
	if m.maxBytes > 0 && maxBytes > m.maxBytes {
		maxBytes = m.maxBytes
	}

	loadLimit := m.textLoadLimit()
	if e.Size > loadLimit {
		return nil, fmt.Errorf("files: %s (%d bytes) exceeds text read limit (%d bytes); use files.meta or shell", e.Path, e.Size, loadLimit)
	}
	raw, err := m.ReadBlobScoped(ctx, blobScope, e.Handle, loadLimit)
	if err != nil {
		if errors.Is(err, media.ErrExceedsLimit) {
			return nil, fmt.Errorf("files: %s exceeds text read limit (%d bytes); use files.meta or shell", e.Path, loadLimit)
		}
		return nil, err
	}
	if isBinaryText(raw) {
		return nil, fmt.Errorf("%w: %s cannot be read as UTF-8 text", ErrBinaryFile, e.Path)
	}

	lines := splitLinesKeepEnding(string(raw))
	totalLines := len(lines)
	if totalLines == 0 {
		return &ReadTextResult{
			Entry:      e,
			Content:    "",
			TotalLines: 0,
			StartLine:  0,
			EndLine:    0,
			Truncated:  false,
		}, nil
	}
	if startLine > totalLines {
		return &ReadTextResult{
			Entry:      e,
			Content:    "",
			TotalLines: totalLines,
			StartLine:  startLine,
			EndLine:    0,
			Truncated:  false,
		}, nil
	}
	if endLine <= 0 || endLine > totalLines {
		endLine = totalLines
	}

	var b strings.Builder
	actualEnd := startLine - 1
	truncated := false
	for idx := startLine - 1; idx < endLine; idx++ {
		line := lines[idx]
		if int64(b.Len()+len(line)) > maxBytes {
			if b.Len() == 0 {
				b.WriteString(truncateUTF8(line, maxBytes))
				actualEnd = idx + 1
			}
			truncated = true
			break
		}
		b.WriteString(line)
		actualEnd = idx + 1
	}
	return &ReadTextResult{
		Entry:      e,
		Content:    b.String(),
		TotalLines: totalLines,
		StartLine:  startLine,
		EndLine:    actualEnd,
		Truncated:  truncated,
	}, nil
}

// Grep searches UTF-8 working-tree files in a project.
func (m *Manager) Grep(ctx context.Context, scope, project, pattern string, opts GrepOptions) (*GrepResult, error) {
	entries, err := m.List(ctx, scope, project, opts.Prefix)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(opts.Prefix, "/") {
		dirPrefix := strings.TrimSuffix(opts.Prefix, "/") + "/"
		filtered := entries[:0]
		for _, e := range entries {
			if strings.HasPrefix(e.Path, dirPrefix) {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	return m.grepEntries(ctx, scope, false, entries, pattern, opts)
}

// ScratchGrep searches UTF-8 files in a session's scratch space.
func (m *Manager) ScratchGrep(ctx context.Context, owner, pattern string, opts GrepOptions) (*GrepResult, error) {
	clean := strings.TrimSuffix(opts.Prefix, "/")
	if clean != "" {
		if err := validPath(clean); err != nil {
			return nil, err
		}
	}
	entries, err := m.ScratchList(ctx, owner)
	if err != nil {
		return nil, err
	}
	if clean != "" {
		wantPrefix := clean
		if strings.HasSuffix(opts.Prefix, "/") {
			wantPrefix = clean + "/"
		}
		filtered := entries[:0]
		for _, e := range entries {
			if strings.HasPrefix(e.Path, wantPrefix) {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	return m.grepEntries(ctx, "", true, entries, pattern, opts)
}

func (m *Manager) grepEntries(ctx context.Context, fixedScope string, useEntryScope bool, entries []Entry, pattern string, opts GrepOptions) (*GrepResult, error) {
	if pattern == "" {
		return nil, fmt.Errorf("%w: pattern must not be empty", ErrInvalidPattern)
	}
	var re *regexp.Regexp
	if opts.Regex {
		expr := pattern
		if opts.IgnoreCase {
			expr = "(?i:" + pattern + ")"
		}
		compiled, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPattern, err)
		}
		re = compiled
	} else if opts.IgnoreCase {
		compiled, err := regexp.Compile("(?i)" + regexp.QuoteMeta(pattern))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPattern, err)
		}
		re = compiled
	}

	maxMatches := opts.MaxMatches
	if maxMatches <= 0 {
		maxMatches = DefaultGrepMaxMatches
	}
	if maxMatches > MaxGrepMatches {
		maxMatches = MaxGrepMatches
	}
	ctxLines := opts.ContextLines
	if ctxLines < 0 {
		ctxLines = 0
	}
	if ctxLines > MaxGrepContextLines {
		ctxLines = MaxGrepContextLines
	}

	perFileLimit := MaxGrepFileBytes
	if m.maxBytes > 0 && m.maxBytes < perFileLimit {
		perFileLimit = m.maxBytes
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	res := &GrepResult{Matches: []GrepMatch{}}
	var totalBytes int64

	for _, e := range entries {
		if len(res.Matches) >= maxMatches {
			res.Truncated = true
			break
		}
		if res.FilesScanned >= MaxGrepFiles {
			res.Truncated = true
			break
		}
		if e.Size > perFileLimit {
			res.SkippedLarge++
			continue
		}
		if totalBytes+e.Size > MaxGrepTotalBytes {
			res.Truncated = true
			break
		}

		blobScope := fixedScope
		if useEntryScope {
			blobScope = e.Scope
		}
		raw, err := m.ReadBlobScoped(ctx, blobScope, e.Handle, perFileLimit)
		if err != nil {
			if errors.Is(err, media.ErrExceedsLimit) {
				res.SkippedLarge++
				continue
			}
			return nil, err
		}
		res.FilesScanned++
		totalBytes += int64(len(raw))
		if isBinaryText(raw) {
			res.SkippedBinary++
			continue
		}

		rawLines := splitLinesKeepEnding(string(raw))
		lines := make([]string, len(rawLines))
		for i, rl := range rawLines {
			lines[i] = stripLineEnding(rl)
		}

		fileMatched := false
		for i, line := range lines {
			byteIdx := -1
			if re != nil {
				if loc := re.FindStringIndex(line); loc != nil {
					byteIdx = loc[0]
				}
			} else {
				byteIdx = strings.Index(line, pattern)
			}
			if byteIdx < 0 {
				continue
			}
			if !fileMatched {
				fileMatched = true
				res.FilesMatched++
			}
			col := utf8.RuneCountInString(line[:byteIdx]) + 1
			match := GrepMatch{
				Path:   e.Path,
				Line:   i + 1,
				Column: col,
				Text:   truncateUTF8(line, MaxGrepLineBytes),
			}
			if ctxLines > 0 {
				bStart := i - ctxLines
				if bStart < 0 {
					bStart = 0
				}
				if bStart < i {
					match.Before = make([]string, 0, i-bStart)
					for j := bStart; j < i; j++ {
						match.Before = append(match.Before, truncateUTF8(lines[j], MaxGrepLineBytes))
					}
				}
				aEnd := i + ctxLines
				if aEnd >= len(lines) {
					aEnd = len(lines) - 1
				}
				if aEnd > i {
					match.After = make([]string, 0, aEnd-i)
					for j := i + 1; j <= aEnd; j++ {
						match.After = append(match.After, truncateUTF8(lines[j], MaxGrepLineBytes))
					}
				}
			}
			res.Matches = append(res.Matches, match)
			if len(res.Matches) >= maxMatches {
				res.Truncated = true
				break
			}
		}
		if res.Truncated {
			break
		}
	}
	return res, nil
}

// Patch applies sequential search-and-replace edits atomically to a working-tree file.
func (m *Manager) Patch(ctx context.Context, scope, project, p string, opts PatchOptions) (*PatchResult, error) {
	if err := validPath(p); err != nil {
		return nil, err
	}
	cur, err := m.Get(ctx, scope, project, p)
	if err != nil {
		return nil, err
	}
	return m.patchEntry(ctx, scope, scope, treeKey(scope, project, p), false, cur, opts)
}

// ScratchPatch applies sequential search-and-replace edits atomically to a scratch file.
func (m *Manager) ScratchPatch(ctx context.Context, scope, owner, name string, opts PatchOptions) (*PatchResult, error) {
	if err := validPath(name); err != nil {
		return nil, err
	}
	cur, err := m.ScratchGet(ctx, owner, name)
	if err != nil {
		return nil, err
	}
	writeScope := scope
	if writeScope == "" {
		writeScope = cur.Scope
	}
	return m.patchEntry(ctx, cur.Scope, writeScope, scratchKey(owner, name), true, cur, opts)
}

func (m *Manager) patchEntry(ctx context.Context, readScope, writeScope, rowKey string, isScratch bool, cur *Entry, opts PatchOptions) (*PatchResult, error) {
	if len(opts.Edits) == 0 {
		return nil, fmt.Errorf("%w: at least one edit is required", ErrPatchFailed)
	}
	for i, ed := range opts.Edits {
		if ed.OldText == "" {
			return nil, fmt.Errorf("%w: edit[%d].old_text must not be empty", ErrPatchFailed, i)
		}
	}
	if opts.ExpectedRevision > 0 && cur.Revision != opts.ExpectedRevision {
		return nil, fmt.Errorf("%w: %s is at revision %d, expected %d", ErrConflict, cur.Path, cur.Revision, opts.ExpectedRevision)
	}

	loadLimit := m.textLoadLimit()
	if cur.Size > loadLimit {
		return nil, fmt.Errorf("files: %s (%d bytes) exceeds text patch limit (%d bytes)", cur.Path, cur.Size, loadLimit)
	}
	raw, err := m.ReadBlobScoped(ctx, readScope, cur.Handle, loadLimit)
	if err != nil {
		if errors.Is(err, media.ErrExceedsLimit) {
			return nil, fmt.Errorf("files: %s exceeds text patch limit (%d bytes)", cur.Path, loadLimit)
		}
		return nil, err
	}
	if isBinaryText(raw) {
		return nil, fmt.Errorf("%w: %s cannot be patched as UTF-8 text", ErrBinaryFile, cur.Path)
	}

	content := string(raw)
	totalReplacements := 0
	for i, ed := range opts.Edits {
		count := strings.Count(content, ed.OldText)
		if count == 0 {
			return nil, fmt.Errorf("%w: edit[%d].old_text not found in %s", ErrPatchFailed, i, cur.Path)
		}
		if count > 1 && !ed.ReplaceAll {
			return nil, fmt.Errorf("%w: edit[%d].old_text matched %d times in %s (set replace_all: true or provide more context)", ErrPatchFailed, i, count, cur.Path)
		}
		if ed.ReplaceAll {
			content = strings.ReplaceAll(content, ed.OldText, ed.NewText)
			totalReplacements += count
		} else {
			content = strings.Replace(content, ed.OldText, ed.NewText, 1)
			totalReplacements++
		}
	}

	patchedBytes := []byte(content)
	ref, err := m.storeFor(writeScope).Put(bytes.NewReader(patchedBytes), cur.MIME, media.Policy{Allow: []string{"*"}, MaxBytes: m.maxBytes})
	if err != nil {
		return nil, err
	}

	var capBytes int64
	var preExtra map[string]int64
	if m.maxScopeBytes != nil && writeScope != "" {
		c, err := m.maxScopeBytes(ctx, writeScope)
		if err != nil {
			return nil, err
		}
		capBytes = c
		if capBytes > 0 && m.extraHandles != nil {
			tenantID, _ := m.scopePrefixesForTenant(writeScope)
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

	var updated *Entry
	runBody := func(tx runtime.Rows) error {
		txm := *m
		txm.meta = tx

		row, ok, err := tx.GetRow(ctx, rowKey)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, cur.Path)
		}
		var latest Entry
		if err := json.Unmarshal([]byte(row.Value), &latest); err != nil {
			return fmt.Errorf("files: corrupt record %q: %w", rowKey, err)
		}
		if latest.Revision != cur.Revision || (cur.Revision == 0 && latest.Handle != cur.Handle) {
			return fmt.Errorf("%w: %s changed concurrently (now revision %d, was %d)", ErrConflict, cur.Path, latest.Revision, cur.Revision)
		}

		if capBytes > 0 {
			handles, err := txm.collectScopeHandlesExcluding(ctx, writeScope, map[string]bool{rowKey: true}, preExtra)
			if err != nil {
				return err
			}
			if existing, ok := handles[ref.Handle]; !ok || ref.Size > existing {
				handles[ref.Handle] = ref.Size
			}
			var total int64
			for _, sz := range handles {
				total += sz
			}
			if total > capBytes {
				return fmt.Errorf("%w: %d bytes would exceed tenant storage cap of %d bytes", ErrStorageQuota, total, capBytes)
			}
		}
		if m.maxTotalBytes > 0 {
			handles, err := txm.collectAllHandlesExcluding(ctx, map[string]bool{rowKey: true}, true, preExtraAll)
			if err != nil {
				return err
			}
			if existing, ok := handles[ref.Handle]; !ok || ref.Size > existing {
				handles[ref.Handle] = ref.Size
			}
			var total int64
			for _, sz := range handles {
				total += sz
			}
			if total > m.maxTotalBytes {
				return fmt.Errorf("%w: %d bytes would exceed runtime storage cap of %d bytes", ErrStorageQuota, total, m.maxTotalBytes)
			}
		}

		e := &Entry{
			Path:     latest.Path,
			Handle:   ref.Handle,
			Size:     ref.Size,
			MIME:     latest.MIME,
			Ts:       txm.now().Unix(),
			Revision: latest.Revision + 1,
		}
		var exp time.Time
		if isScratch {
			e.Scope = writeScope
			if m.ttl > 0 {
				exp = txm.now().Add(m.ttl)
			}
		} else {
			e.Exec = latest.Exec
		}
		if err := txm.putJSON(ctx, rowKey, e, exp); err != nil {
			return err
		}
		updated = e
		return nil
	}

	if txStore, ok := m.meta.(runtime.TransactionalRows); ok {
		if err := txStore.WithRowsTx(ctx, runBody); err != nil {
			return nil, err
		}
	} else {
		if err := runBody(m.meta); err != nil {
			return nil, err
		}
	}

	return &PatchResult{
		Entry:            updated,
		Replacements:     totalReplacements,
		PreviousRevision: cur.Revision,
	}, nil
}

func (m *Manager) textLoadLimit() int64 {
	limit := MaxTextLoadBytes
	if m.maxBytes > 0 && m.maxBytes < limit {
		limit = m.maxBytes
	}
	return limit
}

func isBinaryText(b []byte) bool {
	return bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b)
}

func truncateUTF8(s string, maxBytes int64) string {
	if maxBytes <= 0 || int64(len(s)) <= maxBytes {
		return s
	}
	cut := int(maxBytes)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func splitLinesKeepEnding(s string) []string {
	if s == "" {
		return nil
	}
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func stripLineEnding(s string) string {
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	return s
}
