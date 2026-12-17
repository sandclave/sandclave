// Package workerapi serves the pull-based remote worker HTTP API under
// /worker/api/v1/* with bearer token authentication ("afw_...") and
// job-scoped HMAC blob grants.
package workerapi

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
)

const (
	defaultMaxNixClosureBytes = 512 << 20 // 512 MiB
	defaultMaxNixNarBytes     = 128 << 20 // 128 MiB
	nixGrantDomainPrefix      = "nix-nar-v1:"
	nixGrantTTL               = 30 * time.Minute
)

// NixResolver resolves Nix package closures and fetches verified NAR archives
// for pull-based remote workers (such as the browser unkernel worker).
type NixResolver interface {
	ResolveClosure(ctx context.Context, guestSystem string, packages []string, maxTotalBytes int64) (*nixpkg.ClosureManifest, error)
	FetchNARByHash(ctx context.Context, storeHash string, maxNarBytes int64) (nixpkg.CachedNAR, string, error)
}

const Prefix = "/worker/api/v1"

type jobPresigner interface {
	PresignJobPut(string, int64, string, time.Duration, string) (*media.PresignPutResult, error)
	VerifyJobPut(string, int64, string) bool
}
type jobPresignBudget struct {
	handles    map[string]int64
	totalBytes int64
	expiresAt  time.Time
}

// Handler mounts worker polling, heartbeat, completion, and scoped blob endpoints.
type Handler struct {
	allowWorker     func([]string) bool
	wq              *workerqueue.Store
	blobs           media.Store
	nix             NixResolver
	onComplete      func(ctx context.Context, jobID string) error
	hmacKey         []byte
	maxBlob         int64
	maxNixClosure   int64
	maxNixNar       int64
	log             *slog.Logger
	mux             *http.ServeMux
	now             func() time.Time
	notifyMu        sync.Mutex
	notifyCh        chan struct{}
	probeMu         sync.Mutex
	probeGeneration <-chan struct{}
	probeUntil      time.Time
	probeHint       workerqueue.DispatchHint
	presignMu       sync.Mutex
	presignUsage    map[string]*jobPresignBudget
}

// NotifyQueued wakes any workers waiting in long-poll so newly queued jobs
// dispatch immediately.
func (h *Handler) NotifyQueued() {
	if h == nil {
		return
	}
	h.notifyMu.Lock()
	if h.notifyCh != nil {
		close(h.notifyCh)
		h.notifyCh = make(chan struct{})
	}
	h.notifyMu.Unlock()
}

func (h *Handler) waitChan() <-chan struct{} {
	h.notifyMu.Lock()
	ch := h.notifyCh
	h.notifyMu.Unlock()
	return ch
}

const pollInterval = 250 * time.Millisecond

// Share one indexed, read-only check per interval across long polls. Local
// notifications invalidate it immediately. Other runtime replicas and expired
// leases are discovered on the next interval without a dedicated goroutine.
func (h *Handler) waitingWork(ctx context.Context, generation <-chan struct{}, req workerqueue.PollRequest) (bool, error) {
	h.probeMu.Lock()
	defer h.probeMu.Unlock()
	if generation != h.probeGeneration || !time.Now().Before(h.probeUntil) {
		hint, err := h.wq.Probe(ctx)
		if err != nil {
			return false, err
		}
		h.probeGeneration = generation
		h.probeHint = hint
		h.probeUntil = time.Now().Add(pollInterval)
	}
	return h.probeHint.Matches(req), nil
}

// Config configures the worker API handler.
type Config struct {
	AllowWorker        func([]string) bool // optional deployment policy on authenticated token labels
	Queue              *workerqueue.Store
	Blobs              media.Store
	Nix                NixResolver
	OnComplete         func(ctx context.Context, jobID string) error
	SigningKey         []byte // optional; random 32 bytes generated when empty
	MaxBlob            int64  // default 256 MiB
	MaxNixClosureBytes int64  // default 512 MiB
	MaxNixNarBytes     int64  // default 128 MiB
	Log                *slog.Logger
}

// New creates a Handler with routes registered on an internal ServeMux.
func New(cfg Config) (*Handler, error) {
	key := cfg.SigningKey
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	}
	maxB := cfg.MaxBlob
	if maxB <= 0 {
		maxB = 256 << 20
	}
	maxNixClosure := cfg.MaxNixClosureBytes
	if maxNixClosure <= 0 {
		maxNixClosure = defaultMaxNixClosureBytes
	}
	maxNixNar := cfg.MaxNixNarBytes
	if maxNixNar <= 0 {
		maxNixNar = defaultMaxNixNarBytes
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	h := &Handler{
		allowWorker:   cfg.AllowWorker,
		wq:            cfg.Queue,
		blobs:         cfg.Blobs,
		nix:           cfg.Nix,
		onComplete:    cfg.OnComplete,
		hmacKey:       key,
		maxBlob:       maxB,
		maxNixClosure: maxNixClosure,
		maxNixNar:     maxNixNar,
		log:           log.With("module", "workerapi"),
		mux:           http.NewServeMux(),
		now:           time.Now,
		notifyCh:      make(chan struct{}),
		presignUsage:  make(map[string]*jobPresignBudget),
	}
	h.mux.HandleFunc("POST /worker/api/v1/poll", h.handlePoll)
	h.mux.HandleFunc("POST /worker/api/v1/jobs/{id}/heartbeat", h.handleHeartbeat)
	h.mux.HandleFunc("POST /worker/api/v1/jobs/{id}/complete", h.handleComplete)
	h.mux.HandleFunc("GET /worker/api/v1/blobs/{handle}", h.handleBlobGet)
	h.mux.HandleFunc("PUT /worker/api/v1/blobs/{handle}", h.handleBlobPut)
	h.mux.HandleFunc("POST /worker/api/v1/blobs/presign-put", h.handleBlobPresignPut)
	h.mux.HandleFunc("POST /worker/api/v1/nix/resolve", h.handleNixResolve)
	h.mux.HandleFunc("GET /worker/api/v1/nix/nar/{hash}", h.handleNixNarGet)
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) auth(w http.ResponseWriter, r *http.Request) (*workerqueue.TokenInfo, bool) {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		writeErr(w, http.StatusUnauthorized, "missing worker bearer token")
		return nil, false
	}
	tok, err := h.wq.AuthenticateToken(r.Context(), strings.TrimPrefix(hdr, "Bearer "))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if tok == nil || (h.allowWorker != nil && !h.allowWorker(tok.Labels)) {
		writeErr(w, http.StatusUnauthorized, "invalid or revoked worker token")
		return nil, false
	}
	return tok, true
}

// JobPayload is the JSON job returned to a polling worker with scoped blob grants.
type JobPayload struct {
	LeaseToken        string            `json:"lease_token"`
	ID                string            `json:"id"`
	Scope             string            `json:"scope"`
	Project           string            `json:"project"`
	Command           string            `json:"command"`
	Env               map[string]string `json:"env,omitempty"`
	Image             string            `json:"image,omitempty"`
	Rootfs            string            `json:"rootfs,omitempty"`
	Packages          []string          `json:"packages,omitempty"`
	Manifest          []files.Entry     `json:"manifest,omitempty"`
	Ignore            []string          `json:"ignore,omitempty"`
	WorkDir           string            `json:"work_dir,omitempty"`
	Network           string            `json:"network,omitempty"`
	NetPolicyJSON     string            `json:"net_policy_json,omitempty"`
	MemBytes          int64             `json:"mem_bytes,omitempty"`
	CPULimit          float64           `json:"cpu_limit,omitempty"`
	TimeoutMS         int64             `json:"timeout_ms"`
	OutputLimit       int64             `json:"output_limit"`
	PIDsLimit         int               `json:"pids_limit,omitempty"`
	TmpLimit          int64             `json:"tmp_limit,omitempty"`
	WriteBackFiles    int               `json:"write_back_files"`
	WriteBackBytes    int64             `json:"write_back_bytes"`
	MaxBandwidthBytes int64             `json:"max_bandwidth_bytes,omitempty"`
	ReadGrants        map[string]string `json:"read_grants,omitempty"`
	ReadURLs          map[string]string `json:"read_urls,omitempty"`
	WriteGrant        string            `json:"write_grant"`
	PresignPut        bool              `json:"presign_put,omitempty"`
}

// PresignPutRequest describes a single content-addressed blob the worker wants
// to upload directly to object storage.
type PresignPutRequest struct {
	Handle string `json:"handle"`
	Size   int64  `json:"size"`
	MIME   string `json:"mime,omitempty"`
}

func (h *Handler) handlePoll(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	var req struct {
		WorkerID          string   `json:"worker_id"`
		Name              string   `json:"name"`
		Labels            []string `json:"labels"`
		Provider          string   `json:"provider"`
		Concurrency       int      `json:"concurrency"`
		ActiveJobs        int      `json:"active_jobs"`
		FreeSlots         int      `json:"free_slots"`
		AvailableMemBytes int64    `json:"available_mem_bytes"`
		WaitMS            int      `json:"wait_ms"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	effectiveLabels := intersectLabels(tok.Labels, req.Labels)
	if strings.TrimSpace(req.WorkerID) == "" {
		writeErr(w, http.StatusBadRequest, "worker_id is required")
		return
	}
	poll := workerqueue.PollRequest{TokenID: tok.ID,
		WorkerID:          req.WorkerID,
		Name:              req.Name,
		Labels:            effectiveLabels,
		Provider:          req.Provider,
		Concurrency:       req.Concurrency,
		ActiveJobs:        req.ActiveJobs,
		FreeSlots:         req.FreeSlots,
		AvailableMemBytes: req.AvailableMemBytes,
	}
	// Subscribe before reading so an enqueue between the read and wait
	// cannot be missed.
	ch := h.waitChan()
	rec, err := h.wq.Poll(r.Context(), poll)
	if err == nil && rec == nil && req.WaitMS > 0 {
		deadline := time.NewTimer(time.Duration(min(req.WaitMS, 10000)) * time.Millisecond)
		defer deadline.Stop()
		recheck := time.NewTicker(pollInterval)
		defer recheck.Stop()
		final := false
		for !final && rec == nil && err == nil {
			select {
			case <-r.Context().Done():
				return
			case <-deadline.C:
				final = true
			case <-ch:
			case <-recheck.C:
			}
			ch = h.waitChan()
			var ready bool
			ready, err = h.waitingWork(r.Context(), ch, poll)
			if err != nil || !ready {
				continue
			}
			// A token may have been revoked or expired while waiting.
			if _, ok := h.auth(w, r); !ok {
				return
			}
			rec, err = h.wq.Poll(r.Context(), poll)
		}
	}
	if err != nil {
		if errors.Is(err, workerqueue.ErrWorkerIDOwned) {
			writeErr(w, http.StatusForbidden, err.Error())
		} else {
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if rec == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": nil})
		return
	}

	grantTTL := time.Duration(rec.TimeoutMS)*time.Millisecond + 15*time.Minute
	if grantTTL < 30*time.Minute {
		grantTTL = 30 * time.Minute
	}
	readGrants := make(map[string]string, len(rec.Manifest))
	var readURLs map[string]string
	blobStore := media.ResolveStore(h.blobs, rec.Scope)
	innerStore := media.UnwrapLimited(blobStore)
	getPresigner, canPresignGet := innerStore.(media.Presigner)
	_, canPresignPut := innerStore.(jobPresigner)
	if slices.ContainsFunc(tok.Labels, isScopedWorkerLabel) {
		canPresignPut = false
		canPresignGet = false
	}
	presignTTL := grantTTL
	if maxPresign := 7 * 24 * time.Hour; presignTTL > maxPresign {
		presignTTL = maxPresign
	}
	for _, e := range rec.Manifest {
		if media.ValidHandle(e.Handle) {
			if _, seen := readGrants[e.Handle]; !seen {
				readGrants[e.Handle] = h.mintGrant(rec.LeaseToken, rec.ID, rec.Scope, e.Handle, "get", h.maxBlob, grantTTL)
			}
			if canPresignGet {
				if readURLs == nil {
					readURLs = make(map[string]string, len(rec.Manifest))
				}
				if _, seen := readURLs[e.Handle]; !seen {
					if u, perr := getPresigner.PresignGet(e.Handle, presignTTL, media.PresignOptions{}); perr == nil && u != "" {
						readURLs[e.Handle] = u
					}
				}
			}
		}
	}
	maxPut := rec.WriteBackBytes
	if maxPut <= 0 || maxPut > h.maxBlob {
		maxPut = h.maxBlob
	}
	payload := &JobPayload{
		ID: rec.ID, LeaseToken: rec.LeaseToken,
		Scope:             rec.Scope,
		Project:           rec.Project,
		Command:           rec.Command,
		Env:               rec.Env,
		Image:             rec.Image,
		Rootfs:            rec.Rootfs,
		Packages:          rec.Packages,
		Manifest:          rec.Manifest,
		Ignore:            rec.Ignore,
		WorkDir:           rec.WorkDir,
		Network:           rec.Network,
		NetPolicyJSON:     rec.NetPolicyJSON,
		MemBytes:          rec.MemBytes,
		CPULimit:          rec.CPULimit,
		TimeoutMS:         rec.TimeoutMS,
		OutputLimit:       rec.OutputLimit,
		PIDsLimit:         rec.PIDsLimit,
		TmpLimit:          rec.TmpLimit,
		WriteBackFiles:    rec.WriteBackFiles,
		WriteBackBytes:    rec.WriteBackBytes,
		MaxBandwidthBytes: rec.MaxBandwidthBytes,
		ReadGrants:        readGrants,
		ReadURLs:          readURLs,
		WriteGrant:        h.mintWriteGrant(rec.LeaseToken, rec.ID, rec.Scope, maxPut, rec.WriteBackBytes, rec.WriteBackFiles, grantTTL),
		PresignPut:        canPresignPut,
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": payload})
}

func isScopedWorkerLabel(label string) bool {
	v := strings.ToLower(strings.TrimSpace(label))
	return strings.HasPrefix(v, "browser:") || strings.HasPrefix(v, "cell:")
}

func intersectLabels(tokenLabels, workerLabels []string) []string {
	if len(tokenLabels) == 0 {
		var out []string
		for _, l := range workerLabels {
			if !isScopedWorkerLabel(l) {
				out = append(out, l)
			}
		}
		return out
	}
	if len(workerLabels) == 0 {
		return tokenLabels
	}
	allowed := make(map[string]bool, len(tokenLabels))
	for _, l := range tokenLabels {
		if v := strings.TrimSpace(l); v != "" {
			allowed[v] = true
		}
	}
	seen := make(map[string]bool, len(tokenLabels))
	var out []string
	for _, l := range workerLabels {
		v := strings.TrimSpace(l)
		if v != "" && allowed[v] && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	// Always retain scoped labels from the token so a polling client cannot drop its scope.
	for _, l := range tokenLabels {
		v := strings.TrimSpace(l)
		if v != "" && isScopedWorkerLabel(v) && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (h *Handler) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var req struct {
		LeaseToken string `json:"lease_token"`
		WorkerID   string `json:"worker_id"`
		StdoutTail string `json:"stdout_tail"`
		StderrTail string `json:"stderr_tail"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	cancelReq, err := h.wq.HeartbeatClaim(r.Context(), id, req.WorkerID, tok.ID, req.LeaseToken, req.StdoutTail, req.StderrTail, workerqueue.DefaultLeaseTTL)
	if err != nil {
		if errors.Is(err, workerqueue.ErrLeaseLost) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cancel": cancelReq})
}

func (h *Handler) handleComplete(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var req struct {
		LeaseToken   string                   `json:"lease_token"`
		WorkerID     string                   `json:"worker_id"`
		Status       string                   `json:"status"`
		ExitCode     int                      `json:"exit_code"`
		TimedOut     bool                     `json:"timed_out"`
		Truncated    bool                     `json:"truncated"`
		Error        string                   `json:"error"`
		StdoutTail   string                   `json:"stdout_tail"`
		StderrTail   string                   `json:"stderr_tail"`
		Added        []workerqueue.AddedEntry `json:"added"`
		Deleted      []string                 `json:"deleted"`
		CPUMS        int64                    `json:"cpu_ms"`
		CPUTimeMS    int64                    `json:"cpu_time_ms"`
		WallTimeMS   int64                    `json:"wall_time_ms"`
		PeakMemBytes int64                    `json:"peak_mem_bytes"`
		OOMKilled    bool                     `json:"oom_killed"`
		IngressBytes int64                    `json:"ingress_bytes"`
		EgressBytes  int64                    `json:"egress_bytes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	// OPFS jobs may save directly into their isolated, digest-verifying store.
	if len(req.Added) > 0 {
		rec, err := h.wq.Get(r.Context(), id)
		if err != nil || rec == nil || rec.WorkerID != req.WorkerID || !h.wq.ValidLease(r.Context(), id, req.WorkerID, tok.ID, req.LeaseToken) {
			writeErr(w, 403, "inactive lease")
			return
		}
		if req.Status == workerqueue.StatusCancelled || rec.CancelRequested {
			req.Added = nil
			req.Deleted = nil
		} else {
			store := media.ResolveStore(h.blobs, rec.Scope)
			innerStore := media.UnwrapLimited(store)
			if ps, ok := innerStore.(jobPresigner); ok && !slices.ContainsFunc(tok.Labels, isScopedWorkerLabel) {
				if rec.WriteBackFiles > 0 && len(req.Added) > rec.WriteBackFiles {
					writeErr(w, 400, "too many files")
					return
				}
				manifest := map[string]int64{}
				for _, f := range rec.Manifest {
					manifest[f.Handle] = f.Size
				}
				for _, f := range req.Added {
					if size, ok := manifest[f.Handle]; ok && size == f.Size {
						continue
					}
					if !h.wq.HasUpload(r.Context(), req.LeaseToken, f.Handle, f.Size) {
						if !ps.VerifyJobPut(f.Handle, f.Size, req.LeaseToken) || h.wq.RecordUpload(r.Context(), req.LeaseToken, f.Handle, f.Size) != nil {
							writeErr(w, 400, "unverified direct upload")
							return
						}
					}
				}
			}
			if _, ok := innerStore.(*media.VerifyingStore); ok {
				manifest := map[string]int64{}
				for _, f := range rec.Manifest {
					manifest[f.Handle] = f.Size
				}
				var total int64
				for i, f := range req.Added {
					if !media.ValidHandle(f.Handle) || f.Size < 0 || f.Size > h.maxBlob || (rec.WriteBackFiles > 0 && i >= rec.WriteBackFiles) || (rec.WriteBackBytes > 0 && f.Size > rec.WriteBackBytes-total) {
						writeErr(w, 400, "invalid file delta")
						return
					}
					total += f.Size
					if size, ok := manifest[f.Handle]; ok && size == f.Size {
						continue
					}
					if h.wq.HasUpload(r.Context(), req.LeaseToken, f.Handle, f.Size) {
						continue
					}
					data, err := store.ReadAll(f.Handle, f.Size+1)
					if err != nil || int64(len(data)) != f.Size || h.wq.RecordUpload(r.Context(), req.LeaseToken, f.Handle, f.Size) != nil {
						writeErr(w, 400, "unverified browser file")
						return
					}
				}
			}
		}
	}
	cpuMS := req.CPUTimeMS
	if cpuMS <= 0 {
		cpuMS = req.CPUMS
	}
	if err := h.wq.Complete(r.Context(), workerqueue.CompleteRequest{TokenID: tok.ID, LeaseToken: req.LeaseToken,
		JobID:        id,
		WorkerID:     req.WorkerID,
		Status:       req.Status,
		ExitCode:     req.ExitCode,
		TimedOut:     req.TimedOut,
		Truncated:    req.Truncated,
		Error:        req.Error,
		StdoutTail:   req.StdoutTail,
		StderrTail:   req.StderrTail,
		Added:        req.Added,
		Deleted:      req.Deleted,
		CPUMS:        cpuMS,
		WallTimeMS:   req.WallTimeMS,
		PeakMemBytes: req.PeakMemBytes,
		OOMKilled:    req.OOMKilled,
		IngressBytes: req.IngressBytes,
		EgressBytes:  req.EgressBytes,
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.onComplete != nil {
		if err := h.onComplete(r.Context(), id); err != nil {
			h.log.Warn("remote job complete hook failed", "job", id, "err", err)
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	h.clearPresignUsage(id)
	// A slot completion often frees a tenant/project constraint for queued jobs.
	h.NotifyQueued()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleBlobGet(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	handle := r.PathValue("handle")
	if !media.ValidHandle(handle) {
		writeErr(w, http.StatusBadRequest, "malformed blob handle")
		return
	}
	grant, err := h.verifyGrant(r, "get", handle)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if !h.wq.ActiveClaim(r.Context(), grant.JobID, tok.ID, grant.LeaseToken) {
		writeErr(w, 403, "inactive worker grant")
		return
	}
	blobStore := media.ResolveStore(h.blobs, grant.Scope)
	if blobStore == nil {
		writeErr(w, http.StatusServiceUnavailable, "blob store unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if opener, ok := blobStore.(media.BlobOpener); ok {
		rc, err := opener.Open(handle)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		defer rc.Close()
		_, _ = io.Copy(w, rc)
		return
	}
	b, err := blobStore.ReadAll(handle, h.maxBlob)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	_, _ = w.Write(b)
}

func (h *Handler) handleBlobPut(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	handle := r.PathValue("handle")
	grant, err := h.verifyGrant(r, "put", handle)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if !h.wq.ActiveClaim(r.Context(), grant.JobID, tok.ID, grant.LeaseToken) {
		writeErr(w, 403, "inactive worker grant")
		return
	}
	blobStore := media.ResolveStore(h.blobs, grant.Scope)
	if blobStore == nil {
		writeErr(w, http.StatusServiceUnavailable, "blob store unavailable")
		return
	}
	limit := grant.MaxBytes
	if limit <= 0 || limit > h.maxBlob {
		limit = h.maxBlob
	}
	mime := r.Header.Get("X-AF-MIME")
	if mime == "" {
		mime = "application/octet-stream"
	}
	tmp, err := os.CreateTemp("", "sandclave-upload-*")
	if err != nil {
		writeErr(w, 500, "cannot stage upload")
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(r.Body, limit+1))
	if err != nil || size > limit {
		writeErr(w, 400, "invalid upload size")
		return
	}
	digest := fmt.Sprintf("media:%x", hash.Sum(nil))
	if handle != "_" && handle != digest {
		writeErr(w, 400, "blob hash mismatch")
		return
	}
	if _, err = h.reservePresignBudget(grant, []PresignPutRequest{{Handle: digest, Size: size}}); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		writeErr(w, 500, "cannot rewind upload")
		return
	}
	ref, err := blobStore.Put(tmp, mime, media.Policy{Allow: []string{"*"}, MaxBytes: limit})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if handle != "" && handle != "_" && handle != ref.Handle {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("uploaded content hash %s mismatches target %s", ref.Handle, handle))
		return
	}
	if err := h.wq.RecordUpload(r.Context(), grant.LeaseToken, ref.Handle, ref.Size); err != nil {
		writeErr(w, 500, "upload recording failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "handle": ref.Handle, "size": ref.Size})
}

func (h *Handler) handleBlobPresignPut(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	if slices.ContainsFunc(tok.Labels, isScopedWorkerLabel) {
		writeErr(w, 403, "scoped workers require verified uploads")
		return
	}
	var req struct {
		WriteGrant string              `json:"write_grant"`
		Blobs      []PresignPutRequest `json:"blobs"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	grantTok := strings.TrimSpace(req.WriteGrant)
	if grantTok == "" {
		grantTok = strings.TrimSpace(r.Header.Get("X-AF-Blob-Grant"))
	}
	grant, err := h.verifyGrantToken(grantTok, "put", "*")
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if !h.wq.ActiveClaim(r.Context(), grant.JobID, tok.ID, grant.LeaseToken) {
		writeErr(w, 403, "inactive worker grant")
		return
	}
	blobStore := media.ResolveStore(h.blobs, grant.Scope)
	pp, ok := media.UnwrapLimited(blobStore).(jobPresigner)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "blob store does not support presigned uploads")
		return
	}

	limit := grant.MaxBytes
	if limit <= 0 || limit > h.maxBlob {
		limit = h.maxBlob
	}
	ttl := time.Until(time.Unix(grant.Exp, 0))
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}

	// Deduplicate and validate the full batch before reserving budget or minting URLs.
	unique := make([]PresignPutRequest, 0, len(req.Blobs))
	seenReq := make(map[string]int64, len(req.Blobs))
	for _, b := range req.Blobs {
		if !media.ValidHandle(b.Handle) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("malformed blob handle %q", b.Handle))
			return
		}
		if b.Size < 0 || b.Size > limit {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("blob %s size %d exceeds limit %d", b.Handle, b.Size, limit))
			return
		}
		if prevSz, dup := seenReq[b.Handle]; dup {
			if prevSz != b.Size {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("conflicting sizes for blob %s", b.Handle))
				return
			}
			continue
		}
		seenReq[b.Handle] = b.Size
		unique = append(unique, b)
	}

	reserved, rerr := h.reservePresignBudget(grant, unique)
	if rerr != nil {
		writeErr(w, http.StatusBadRequest, rerr.Error())
		return
	}

	rec, rerr2 := h.wq.Get(r.Context(), grant.JobID)
	manifest := map[string]int64{}
	if rerr2 == nil && rec != nil {
		for _, e := range rec.Manifest {
			manifest[e.Handle] = e.Size
		}
	}

	targets := make(map[string]*media.PresignPutResult, len(unique))
	for i, b := range unique {
		if sz, inManifest := manifest[b.Handle]; inManifest && sz == b.Size {
			if reserved[b.Handle] {
				h.releasePresignHandle(grant.JobID, b.Handle)
			}
			targets[b.Handle] = &media.PresignPutResult{Exists: true}
			continue
		}
		res, perr := pp.PresignJobPut(b.Handle, b.Size, b.MIME, ttl, grant.LeaseToken)
		if perr != nil {
			// Release unminted reservations on error.
			for j := i; j < len(unique); j++ {
				if reserved[unique[j].Handle] {
					h.releasePresignHandle(grant.JobID, unique[j].Handle)
				}
			}
			writeErr(w, http.StatusInternalServerError, perr.Error())
			return
		}
		targets[b.Handle] = res
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "targets": targets})
}

func (h *Handler) reservePresignBudget(grant blobGrant, items []PresignPutRequest) (map[string]bool, error) {
	if grant.JobID == "" || len(items) == 0 {
		return nil, nil
	}
	now := h.now()
	h.presignMu.Lock()
	defer h.presignMu.Unlock()
	for jid, st := range h.presignUsage {
		if now.After(st.expiresAt) {
			delete(h.presignUsage, jid)
		}
	}
	st := h.presignUsage[grant.JobID]
	if st == nil {
		exp := time.Unix(grant.Exp, 0)
		if exp.Before(now.Add(time.Minute)) {
			exp = now.Add(time.Minute)
		}
		st = &jobPresignBudget{
			handles:   make(map[string]int64, len(items)),
			expiresAt: exp,
		}
		h.presignUsage[grant.JobID] = st
	}
	var addFiles int
	var addBytes int64
	for _, item := range items {
		if size, already := st.handles[item.Handle]; already {
			if size != item.Size {
				return nil, fmt.Errorf("inconsistent upload size")
			}
			continue
		}
		addFiles++
		addBytes += item.Size
	}
	if grant.MaxFiles > 0 && len(st.handles)+addFiles > grant.MaxFiles {
		return nil, fmt.Errorf("presign-put batch exceeds job write_back max_files (%d)", grant.MaxFiles)
	}
	if grant.MaxTotalBytes > 0 && st.totalBytes+addBytes > grant.MaxTotalBytes {
		return nil, fmt.Errorf("presign-put batch exceeds job write_back max_bytes (%d)", grant.MaxTotalBytes)
	}
	newlyReserved := make(map[string]bool, addFiles)
	for _, item := range items {
		if _, already := st.handles[item.Handle]; already {
			continue
		}
		st.handles[item.Handle] = item.Size
		st.totalBytes += item.Size
		newlyReserved[item.Handle] = true
	}
	return newlyReserved, nil
}

func (h *Handler) releasePresignHandle(jobID, handle string) {
	if jobID == "" || handle == "" {
		return
	}
	h.presignMu.Lock()
	defer h.presignMu.Unlock()
	if st := h.presignUsage[jobID]; st != nil {
		if sz, ok := st.handles[handle]; ok {
			delete(st.handles, handle)
			st.totalBytes -= sz
			if st.totalBytes < 0 {
				st.totalBytes = 0
			}
		}
	}
}

func (h *Handler) clearPresignUsage(jobID string) {
	if jobID == "" {
		return
	}
	h.presignMu.Lock()
	delete(h.presignUsage, jobID)
	h.presignMu.Unlock()
}

type blobGrant struct {
	LeaseToken    string `json:"lease_token"`
	JobID         string `json:"j"`
	Scope         string `json:"sc,omitempty"`
	Handle        string `json:"h"`
	Op            string `json:"op"`
	MaxBytes      int64  `json:"max,omitempty"`
	MaxTotalBytes int64  `json:"mt,omitempty"`
	MaxFiles      int    `json:"mf,omitempty"`
	Exp           int64  `json:"exp"`
}

func (h *Handler) mintGrant(lease, jobID, scope, handle, op string, maxBytes int64, ttl time.Duration) string {
	return h.signGrant(blobGrant{LeaseToken: lease,
		JobID:    jobID,
		Scope:    scope,
		Handle:   handle,
		Op:       op,
		MaxBytes: maxBytes,
		Exp:      h.now().Add(ttl).Unix(),
	})
}

func (h *Handler) mintWriteGrant(lease, jobID, scope string, maxBlobBytes, maxTotalBytes int64, maxFiles int, ttl time.Duration) string {
	return h.signGrant(blobGrant{LeaseToken: lease,
		JobID:         jobID,
		Scope:         scope,
		Handle:        "*",
		Op:            "put",
		MaxBytes:      maxBlobBytes,
		MaxTotalBytes: maxTotalBytes,
		MaxFiles:      maxFiles,
		Exp:           h.now().Add(ttl).Unix(),
	})
}

func (h *Handler) signGrant(g blobGrant) string {
	raw, _ := json.Marshal(g)
	enc := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, h.hmacKey)
	_, _ = mac.Write([]byte(enc))
	sig := hex.EncodeToString(mac.Sum(nil))
	return enc + "." + sig
}

func (h *Handler) verifyGrant(r *http.Request, op, handle string) (blobGrant, error) {
	tok := r.Header.Get("X-AF-Blob-Grant")
	if tok == "" {
		tok = r.URL.Query().Get("grant")
	}
	return h.verifyGrantToken(tok, op, handle)
}

func (h *Handler) verifyGrantToken(tok, op, handle string) (blobGrant, error) {
	enc, sigHex, ok := strings.Cut(tok, ".")
	if !ok || enc == "" || sigHex == "" {
		return blobGrant{}, fmt.Errorf("missing blob grant")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return blobGrant{}, fmt.Errorf("bad blob grant signature")
	}
	mac := hmac.New(sha256.New, h.hmacKey)
	_, _ = mac.Write([]byte(enc))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return blobGrant{}, fmt.Errorf("blob grant signature invalid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return blobGrant{}, fmt.Errorf("bad blob grant encoding")
	}
	var g blobGrant
	if err := json.Unmarshal(raw, &g); err != nil {
		return blobGrant{}, fmt.Errorf("bad blob grant payload")
	}
	if h.now().Unix() > g.Exp {
		return blobGrant{}, fmt.Errorf("blob grant expired")
	}
	if g.Op != op {
		return blobGrant{}, fmt.Errorf("blob grant does not permit %s", op)
	}
	if g.Handle != "*" && g.Handle != handle {
		return blobGrant{}, fmt.Errorf("blob grant scoped to another handle")
	}
	return g, nil
}

type nixNarGrant struct {
	TokenID    string `json:"tid"`
	JobID      string `json:"jid,omitempty"`
	LeaseToken string `json:"lt,omitempty"`
	StoreHash  string `json:"sh"`
	StorePath  string `json:"sp"`
	NarSHA256  string `json:"sha"`
	NarSize    int64  `json:"sz"`
	Exp        int64  `json:"exp"`
}

func (h *Handler) mintNixGrant(tokenID, jobID, leaseToken, storeHash, storePath, narSHA256 string, narSize int64, ttl time.Duration) string {
	raw, _ := json.Marshal(nixNarGrant{
		TokenID:    tokenID,
		JobID:      jobID,
		LeaseToken: leaseToken,
		StoreHash:  storeHash,
		StorePath:  storePath,
		NarSHA256:  narSHA256,
		NarSize:    narSize,
		Exp:        h.now().Add(ttl).Unix(),
	})
	enc := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, h.hmacKey)
	_, _ = mac.Write([]byte(nixGrantDomainPrefix + enc))
	return enc + "." + hex.EncodeToString(mac.Sum(nil))
}

func (h *Handler) verifyNixGrant(r *http.Request, tokenID, storeHash string) (nixNarGrant, error) {
	tok := strings.TrimSpace(r.Header.Get("X-AF-Nix-Grant"))
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("grant"))
	}
	enc, sigHex, ok := strings.Cut(tok, ".")
	if !ok || enc == "" || sigHex == "" {
		return nixNarGrant{}, fmt.Errorf("missing nix grant")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return nixNarGrant{}, fmt.Errorf("bad nix grant signature")
	}
	mac := hmac.New(sha256.New, h.hmacKey)
	_, _ = mac.Write([]byte(nixGrantDomainPrefix + enc))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nixNarGrant{}, fmt.Errorf("nix grant signature invalid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nixNarGrant{}, fmt.Errorf("bad nix grant encoding")
	}
	var g nixNarGrant
	if err := json.Unmarshal(raw, &g); err != nil {
		return nixNarGrant{}, fmt.Errorf("bad nix grant payload")
	}
	if h.now().Unix() > g.Exp {
		return nixNarGrant{}, fmt.Errorf("nix grant expired")
	}
	if g.TokenID != tokenID {
		return nixNarGrant{}, fmt.Errorf("nix grant scoped to another worker token")
	}
	if g.StoreHash != storeHash {
		return nixNarGrant{}, fmt.Errorf("nix grant scoped to another store hash")
	}
	return g, nil
}

type nixResolveEntryResponse struct {
	StorePath  string   `json:"store_path"`
	BaseName   string   `json:"base_name"`
	StoreHash  string   `json:"store_hash"`
	NarHash    string   `json:"nar_hash"`
	NarSHA256  string   `json:"nar_sha256"`
	NarSize    int64    `json:"nar_size"`
	NarGrant   string   `json:"nar_grant"`
	References []string `json:"references,omitempty"`
}

func isNixClientError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "unsupported guest system") ||
		strings.Contains(msg, "at least one package") ||
		strings.Contains(msg, "invalid package") ||
		strings.Contains(msg, "exceeds max_packages") ||
		strings.Contains(msg, "package name") ||
		strings.Contains(msg, "denied by") ||
		strings.Contains(msg, "not in allow_packages")
}

func (h *Handler) handleNixResolve(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	if h.nix == nil {
		writeErr(w, http.StatusNotImplemented, "nix package resolution is not enabled on this server")
		return
	}
	var req struct {
		Packages   []string `json:"packages"`
		System     string   `json:"system"`
		JobID      string   `json:"job_id,omitempty"`
		LeaseToken string   `json:"lease_token,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.Packages) == 0 {
		writeErr(w, http.StatusBadRequest, "packages must be a non-empty array")
		return
	}
	boundJobID, boundLeaseToken, allowed := h.wq.ActivePackageClaim(r.Context(), tok.ID, req.JobID, req.LeaseToken, req.Packages)
	if !allowed {
		writeErr(w, 403, "packages not requested by an active job")
		return
	}
	man, err := h.nix.ResolveClosure(r.Context(), req.System, req.Packages, h.maxNixClosure)
	if err != nil {
		status := http.StatusBadGateway
		if isNixClientError(err) {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}
	entries := make([]nixResolveEntryResponse, 0, len(man.Entries))
	for _, ent := range man.Entries {
		entries = append(entries, nixResolveEntryResponse{
			StorePath:  ent.StorePath,
			BaseName:   ent.BaseName,
			StoreHash:  ent.StoreHash,
			NarHash:    ent.NarHash,
			NarSHA256:  ent.NarSHA256,
			NarSize:    ent.NarSize,
			NarGrant:   h.mintNixGrant(tok.ID, boundJobID, boundLeaseToken, ent.StoreHash, ent.StorePath, ent.NarSHA256, ent.NarSize, nixGrantTTL),
			References: ent.References,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"system":           man.System,
		"key":              man.Key,
		"packages":         man.Packages,
		"root_store_paths": man.RootStorePaths,
		"entries":          entries,
		"total_nar_bytes":  man.TotalNarBytes,
	})
}

func acceptsGzip(hdr string) bool {
	for _, part := range strings.Split(hdr, ",") {
		enc, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(enc), "gzip") {
			return true
		}
	}
	return false
}

func (h *Handler) handleNixNarGet(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.auth(w, r)
	if !ok {
		return
	}
	if h.nix == nil {
		writeErr(w, http.StatusNotImplemented, "nix package resolution is not enabled on this server")
		return
	}
	storeHash := r.PathValue("hash")
	if err := nixpkg.ValidateStoreHash(storeHash); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	grant, err := h.verifyNixGrant(r, tok.ID, storeHash)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if grant.JobID == "" || grant.LeaseToken == "" || !h.wq.ActiveClaim(r.Context(), grant.JobID, tok.ID, grant.LeaseToken) {
		writeErr(w, http.StatusForbidden, "inactive worker grant")
		return
	}
	if h.maxNixNar > 0 && grant.NarSize > h.maxNixNar {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("nar size %d exceeds limit %d", grant.NarSize, h.maxNixNar))
		return
	}
	cached, narSHA, err := h.nix.FetchNARByHash(r.Context(), storeHash, h.maxNixNar)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if narSHA != grant.NarSHA256 || cached.NarSize != grant.NarSize || cached.StorePath != grant.StorePath {
		writeErr(w, http.StatusBadGateway, "resolved NAR metadata does not match signed grant")
		return
	}
	f, err := os.Open(cached.NARPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/x-nix-archive")
	w.Header().Set("X-Nix-Store-Path", cached.StorePath)
	w.Header().Set("X-Nix-Nar-SHA256", narSHA)
	w.Header().Set("X-Nix-Nar-Size", strconv.FormatInt(cached.NarSize, 10))
	w.Header().Set("Cache-Control", "private, max-age=86400, immutable")
	w.Header().Set("Vary", "Accept-Encoding")

	if acceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		gw, gerr := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if gerr != nil {
			gw = gzip.NewWriter(w)
		}
		_, _ = io.Copy(gw, f)
		_ = gw.Close()
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(cached.NarSize, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}
