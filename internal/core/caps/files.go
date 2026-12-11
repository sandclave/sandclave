package caps

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/session"
)

// FileHandlers exposes the user-scoped file store as session op handlers.
func FileHandlers(m *files.Manager, agent string) map[string]session.OpHandler {
	return FileHandlersWithMedia(m, agent, nil)
}

// FileHandlersWithMedia exposes the user-scoped file store and automatically
// grants read/written handles in mediaSvc under the acting scope so loops can
// pass a files.meta or files.read handle straight to llm.chat or session.send.
func FileHandlersWithMedia(m *files.Manager, agent string, mediaSvc *media.Service) map[string]session.OpHandler {
	disabled := m == nil
	scope := func(ctx context.Context) string {
		if p := session.ScopePrefixFromCtx(ctx); p != "" {
			return p
		}
		return "agent:" + agent
	}
	fail := func(err error) (string, bool) {
		b, _ := json.Marshal(err.Error())
		return string(b), false
	}
	okJSON := func(v any) (string, bool) {
		b, err := json.Marshal(v)
		if err != nil {
			return fail(err)
		}
		return string(b), true
	}
	guard := func() error {
		if disabled {
			return errors.New("files store unavailable (disabled at boot)")
		}
		return nil
	}
	// contentOf decodes the op's file content: Data (base64) wins over
	// Content (utf-8). One of the two must be present.
	contentOf := func(op session.Op) ([]byte, string, error) {
		if op.Data != "" {
			b, err := base64.StdEncoding.DecodeString(op.Data)
			if err != nil {
				return nil, "", err
			}
			mime := op.Mime
			if mime == "" {
				mime = "application/octet-stream"
			}
			return b, mime, nil
		}
		if op.Content == "" {
			return nil, "", errNoContent
		}
		return []byte(op.Content), op.Mime, nil
	}

	return map[string]session.OpHandler{
		// files.projects lists the project names in the caller's own scope.
		// There is no way to name another scope: the engine resolves it.
		"files.projects": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			projects, err := m.Projects(ctx, scope(ctx))
			if err != nil {
				return fail(err)
			}
			return okJSON(projects)
		},
		// files.put accepts content (utf-8), {data=base64}, or {handle=...} —
		// a put-by-handle records the tree entry pointing at an existing blob
		// (rollback restores a commit's tree without bytes crossing script).
		"files.put": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			if op.Handle != "" {
				if err := mediaSvc.Authorize(ctx, scope(ctx), op.Handle); err != nil {
					return fail(err)
				}
				e, err := m.PutHandle(ctx, scope(ctx), op.Project, op.Path, op.Handle, op.Mime)
				if err != nil {
					return fail(err)
				}
				return okJSON(map[string]any{"ok": true, "entry": e})
			}
			b, mime, err := contentOf(op)
			if err != nil {
				return fail(err)
			}
			e, err := m.Put(ctx, scope(ctx), op.Project, op.Path, bytes.NewReader(b), mime)
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, scope(ctx), e.Handle, "files")
			return okJSON(map[string]any{"ok": true, "entry": e})
		},

		// files.meta returns the handle + metadata; raw bytes never cross the
		// script bridge (materialization is engine-side: shell mounts, llm parts).
		"files.meta": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			e, err := m.Get(ctx, sc, op.Project, op.Path)
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, sc, e.Handle, "files")
			return okJSON(map[string]any{"ok": true, "entry": e})
		},

		// files.read returns bounded UTF-8 text (or a line slice) plus entry metadata.
		"files.read": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			res, err := m.ReadText(ctx, sc, op.Project, op.Path, readOptsOf(op))
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, sc, res.Entry.Handle, "files")
			return okJSON(map[string]any{
				"ok":          true,
				"entry":       res.Entry,
				"content":     res.Content,
				"total_lines": res.TotalLines,
				"start_line":  res.StartLine,
				"end_line":    res.EndLine,
				"truncated":   res.Truncated,
			})
		},

		// files.grep searches bounded UTF-8 files in a project.
		"files.grep": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			res, err := m.Grep(ctx, sc, op.Project, op.Pattern, grepOptsOf(op))
			if err != nil {
				return fail(err)
			}
			return okJSON(map[string]any{
				"ok":             true,
				"matches":        res.Matches,
				"files_scanned":  res.FilesScanned,
				"files_matched":  res.FilesMatched,
				"truncated":      res.Truncated,
				"skipped_binary": res.SkippedBinary,
				"skipped_large":  res.SkippedLarge,
			})
		},

		// files.patch applies exact search-and-replace edits to a UTF-8 file.
		"files.patch": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			res, err := m.Patch(ctx, sc, op.Project, op.Path, patchOptsOf(op))
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, sc, res.Entry.Handle, "files")
			return okJSON(map[string]any{
				"ok":                true,
				"entry":             res.Entry,
				"replacements":      res.Replacements,
				"previous_revision": res.PreviousRevision,
			})
		},

		"files.list": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			entries, err := m.List(ctx, sc, op.Project, op.Path)
			if err != nil {
				return fail(err)
			}
			for _, e := range entries {
				if e.Handle != "" {
					_ = mediaSvc.Grant(ctx, sc, e.Handle, "files")
				}
			}
			return okJSON(map[string]any{"ok": true, "entries": entries})
		},

		"files.delete": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			if err := m.Delete(ctx, scope(ctx), op.Project, op.Path); err != nil {
				return fail(err)
			}
			return `{"ok":true}`, true
		},

		"files.commit": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			ref := op.Ref
			if ref == "" {
				ref = "main"
			}
			c, err := m.Commit(ctx, scope(ctx), op.Project, ref, op.CommitMsg)
			if err != nil {
				return fail(err)
			}
			return okJSON(map[string]any{"ok": true, "commit": c})
		},

		// files.checkout resolves a ref or commit id to a manifest
		// ({commit, files:[{path,handle,size}]}); consumers materialize
		// engine-side.
		"files.checkout": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			man, err := m.Checkout(ctx, sc, op.Project, op.Ref)
			if err != nil {
				return fail(err)
			}
			if man != nil {
				for _, f := range man.Files {
					if f.Handle != "" {
						_ = mediaSvc.Grant(ctx, sc, f.Handle, "files")
					}
				}
			}
			return okJSON(map[string]any{"ok": true, "manifest": man})
		},

		"files.scratch.put": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			if op.Handle != "" {
				if err := mediaSvc.Authorize(ctx, sc, op.Handle); err != nil {
					return fail(err)
				}
				e, err := m.ScratchPutHandleScoped(ctx, sc, op.Owner, op.Path, op.Handle, op.Mime)
				if err != nil {
					return fail(err)
				}
				return okJSON(map[string]any{"ok": true, "entry": e})
			}
			b, mime, err := contentOf(op)
			if err != nil {
				return fail(err)
			}
			e, err := m.ScratchPutScoped(ctx, sc, op.Owner, op.Path, bytes.NewReader(b), mime)
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, sc, e.Handle, "files")
			return okJSON(map[string]any{"ok": true, "entry": e})
		},

		"files.scratch.meta": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			e, err := m.ScratchGet(ctx, op.Owner, op.Path)
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, scope(ctx), e.Handle, "files")
			return okJSON(map[string]any{"ok": true, "entry": e})
		},

		"files.scratch.read": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			res, err := m.ScratchReadText(ctx, op.Owner, op.Path, readOptsOf(op))
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, scope(ctx), res.Entry.Handle, "files")
			return okJSON(map[string]any{
				"ok":          true,
				"entry":       res.Entry,
				"content":     res.Content,
				"total_lines": res.TotalLines,
				"start_line":  res.StartLine,
				"end_line":    res.EndLine,
				"truncated":   res.Truncated,
			})
		},

		"files.scratch.grep": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			res, err := m.ScratchGrep(ctx, op.Owner, op.Pattern, grepOptsOf(op))
			if err != nil {
				return fail(err)
			}
			return okJSON(map[string]any{
				"ok":             true,
				"matches":        res.Matches,
				"files_scanned":  res.FilesScanned,
				"files_matched":  res.FilesMatched,
				"truncated":      res.Truncated,
				"skipped_binary": res.SkippedBinary,
				"skipped_large":  res.SkippedLarge,
			})
		},

		"files.scratch.patch": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			res, err := m.ScratchPatch(ctx, sc, op.Owner, op.Path, patchOptsOf(op))
			if err != nil {
				return fail(err)
			}
			_ = mediaSvc.Grant(ctx, sc, res.Entry.Handle, "files")
			return okJSON(map[string]any{
				"ok":                true,
				"entry":             res.Entry,
				"replacements":      res.Replacements,
				"previous_revision": res.PreviousRevision,
			})
		},

		"files.scratch.list": func(ctx context.Context, op session.Op) (string, bool) {
			if err := guard(); err != nil {
				return fail(err)
			}
			entries, err := m.ScratchList(ctx, op.Owner)
			if err != nil {
				return fail(err)
			}
			sc := scope(ctx)
			for _, e := range entries {
				if e.Handle != "" {
					_ = mediaSvc.Grant(ctx, sc, e.Handle, "files")
				}
			}
			return okJSON(map[string]any{"ok": true, "entries": entries})
		},
	}
}

func readOptsOf(op session.Op) files.ReadTextOptions {
	return files.ReadTextOptions{
		StartLine: op.StartLine,
		EndLine:   op.EndLine,
		Limit:     op.Limit,
		MaxBytes:  op.MaxBytes,
	}
}

func grepOptsOf(op session.Op) files.GrepOptions {
	return files.GrepOptions{
		Prefix:       op.Path,
		Regex:        op.Regex,
		IgnoreCase:   op.IgnoreCase,
		MaxMatches:   op.MaxMatches,
		ContextLines: op.ContextLines,
	}
}

func patchOptsOf(op session.Op) files.PatchOptions {
	var edits []files.PatchEdit
	if len(op.Edits) > 0 {
		edits = make([]files.PatchEdit, len(op.Edits))
		for i, ed := range op.Edits {
			edits[i] = files.PatchEdit{
				OldText:    ed.OldText,
				NewText:    ed.NewText,
				ReplaceAll: ed.ReplaceAll,
			}
		}
	} else if op.OldText != "" || op.NewText != "" || op.ReplaceAll {
		edits = []files.PatchEdit{{
			OldText:    op.OldText,
			NewText:    op.NewText,
			ReplaceAll: op.ReplaceAll,
		}}
	}
	return files.PatchOptions{
		Edits:            edits,
		ExpectedRevision: op.ExpectedRevision,
	}
}

var errNoContent = errors.New("files.put requires content or data")
