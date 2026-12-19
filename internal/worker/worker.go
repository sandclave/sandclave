package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/worker/netstack"
	"github.com/sandclave/sandclave/internal/workerapi"
)

// ExecRequest is the materialized execution input passed to Runner.
type ExecRequest struct {
	Job        workerapi.JobPayload
	WorkDir    string // host path to materialized workspace
	Rootfs     string
	Binds      []sandbox.Bind
	NetNSPath  string // isolated Linux netns path when job.Network == "public"
	ResolvConf string // isolated resolv.conf path when job.Network == "public"
	OnOutput   func(stream string, chunk []byte)
}

// ExecFunc executes a materialized remote job and returns a sandbox Result.
type ExecFunc func(ctx context.Context, req ExecRequest) (*sandbox.Result, error)

// Config configures an external Sandclave worker daemon.
type Config struct {
	WorkerID             string
	Name                 string
	ServerURL            string
	Token                string
	Labels               []string
	Provider             string // gvisor | microsandbox
	Concurrency          int
	MaxJobMemoryBytes    int64
	MaxTotalMemoryBytes  int64
	CacheDir             string
	ScratchDir           string
	CacheMaxBytes        int64
	PollInterval         time.Duration
	HeartbeatInterval    time.Duration
	Runner               ExecFunc // optional custom runner (used in tests)
	SandboxRunner        sandbox.Runner
	SandboxEnvs          *sandbox.Envs
	Nix                  *nixpkg.Engine
	InterceptApt         *bool
	ShimsDir             string
	DefaultRootfs        string
	NetPolicy            netstack.Policy
	AllowNetEgressOptOut bool
	NetFactory           func(policy netstack.Policy, log *slog.Logger) (JobNetworkHandle, error) // optional override for tests
	Log                  *slog.Logger
}

// Agent polls the core control plane, caches workspace blobs locally, runs jobs
// inside the configured sandbox, streams heartbeats, and uploads only deltas.
type Agent struct {
	cfg           Config
	cache         *Cache
	scratchDir    string
	shimsDir      string
	shimsImage    string
	client        *http.Client
	blobClient    *http.Client
	log           *slog.Logger
	active        atomic.Int32
	fastPathSkips atomic.Int64
	slotMu        sync.Mutex
	activeSlots   int
	reservedMem   int64
	slotFreedCh   chan struct{}
}

// New constructs a worker Agent.
func New(cfg Config) (*Agent, error) {
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, fmt.Errorf("worker: server URL is required")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("worker: token is required")
	}
	if cfg.WorkerID == "" {
		cfg.WorkerID = "worker-" + uuid.NewString()[:8]
	}
	if cfg.Name == "" {
		if h, _ := os.Hostname(); h != "" {
			cfg.Name = h
		} else {
			cfg.Name = cfg.WorkerID
		}
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Second
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "sandclave-worker-cache")
	}
	cache, err := OpenCache(cacheDir, cfg.CacheMaxBytes)
	if err != nil {
		return nil, err
	}
	scratchDir := strings.TrimSpace(cfg.ScratchDir)
	if scratchDir == "" {
		scratchDir = filepath.Join(filepath.Dir(cacheDir), "worker-scratch")
	}
	if err := os.MkdirAll(scratchDir, 0o700); err != nil {
		return nil, fmt.Errorf("worker: create scratch dir %s: %w", scratchDir, err)
	}
	var shimsDir, shimsImage string
	if cfg.InterceptApt == nil || *cfg.InterceptApt {
		baseShims := strings.TrimSpace(cfg.ShimsDir)
		if baseShims == "" {
			baseShims = filepath.Join(filepath.Dir(scratchDir), "worker-shims")
		}
		useShimsEROFS := strings.EqualFold(cfg.Provider, "microsandbox") &&
			(runtime.GOOS == "windows" || (cfg.Nix != nil && cfg.Nix.EffectiveBackend() == "nova-nix"))
		if useShimsEROFS {
			var serr error
			shimsImage, serr = nixpkg.BuildShimsEROFS(baseShims)
			if serr != nil {
				return nil, serr
			}
		} else {
			var serr error
			shimsDir, serr = nixpkg.EnsureShims(baseShims)
			if serr != nil {
				return nil, serr
			}
		}
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	return &Agent{
		cfg:         cfg,
		cache:       cache,
		scratchDir:  scratchDir,
		shimsDir:    shimsDir,
		shimsImage:  shimsImage,
		client:      &http.Client{Timeout: 60 * time.Second},
		blobClient:  &http.Client{Timeout: 5 * time.Minute},
		slotFreedCh: make(chan struct{}, 1),
		log:         log.With("module", "worker", "worker_id", cfg.WorkerID),
	}, nil
}

// Cache returns the NVMe blob cache (useful for cache hit/miss verification).
func (a *Agent) Cache() *Cache { return a.cache }

// ScratchDir returns the configured per-job workspace scratch directory.
func (a *Agent) ScratchDir() string { return a.scratchDir }

// FastPathSkips returns how many unmodified files skipped Stage 3 SHA-256 hashing.
func (a *Agent) FastPathSkips() int64 { return a.fastPathSkips.Load() }

// Run starts the slot-pool coordinator and blocks until ctx is canceled.
// Multiple slots run concurrently while queued jobs wait cleanly and dispatch
// the instant an active slot completes.
func (a *Agent) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		freeSlots, availMem, active := a.capacitySnapshot()
		if freeSlots <= 0 || (a.cfg.MaxTotalMemoryBytes > 0 && availMem <= 0) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-a.slotFreedCh:
				continue
			}
		}
		waitMS := 0
		if a.cfg.PollInterval >= time.Second {
			waitMS = 5000
		}
		job, err := a.pollOnce(ctx, freeSlots, availMem, active, waitMS)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			a.log.Warn("worker poll failed", "err", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-a.slotFreedCh:
			case <-time.After(a.cfg.PollInterval):
			}
			continue
		}
		if job == nil {
			if waitMS > 0 {
				continue
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-a.slotFreedCh:
			case <-time.After(a.cfg.PollInterval):
			}
			continue
		}
		reserve := effectiveJobMemory(job.MemBytes, a.cfg.MaxJobMemoryBytes)
		if a.cfg.MaxTotalMemoryBytes > 0 && reserve <= 0 {
			reserve = 256 << 20
		}
		a.acquireSlot(reserve)
		wg.Add(1)
		go func(j workerapi.JobPayload, resBytes int64) {
			defer wg.Done()
			defer a.releaseSlot(resBytes)
			a.executeJob(ctx, j)
		}(*job, reserve)
	}
	return ctx.Err()
}

func (a *Agent) capacitySnapshot() (freeSlots int, availMem int64, active int) {
	a.slotMu.Lock()
	defer a.slotMu.Unlock()
	active = a.activeSlots
	freeSlots = a.cfg.Concurrency - a.activeSlots
	if freeSlots < 0 {
		freeSlots = 0
	}
	if a.cfg.MaxTotalMemoryBytes > 0 {
		availMem = a.cfg.MaxTotalMemoryBytes - a.reservedMem
		if availMem < 0 {
			availMem = 0
		}
	}
	return freeSlots, availMem, active
}

func (a *Agent) acquireSlot(memBytes int64) {
	a.slotMu.Lock()
	a.activeSlots++
	a.reservedMem += memBytes
	a.active.Store(int32(a.activeSlots))
	a.slotMu.Unlock()
}

func (a *Agent) releaseSlot(memBytes int64) {
	a.slotMu.Lock()
	if a.activeSlots > 0 {
		a.activeSlots--
	}
	a.reservedMem -= memBytes
	if a.reservedMem < 0 {
		a.reservedMem = 0
	}
	a.active.Store(int32(a.activeSlots))
	a.slotMu.Unlock()
	select {
	case a.slotFreedCh <- struct{}{}:
	default:
	}
}

func (a *Agent) pollOnce(ctx context.Context, freeSlots int, availMem int64, active, waitMS int) (*workerapi.JobPayload, error) {
	body, _ := json.Marshal(map[string]any{
		"worker_id":           a.cfg.WorkerID,
		"name":                a.cfg.Name,
		"labels":              a.cfg.Labels,
		"provider":            a.cfg.Provider,
		"concurrency":         a.cfg.Concurrency,
		"active_jobs":         active,
		"free_slots":          freeSlots,
		"available_mem_bytes": availMem,
		"wait_ms":             waitMS,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ServerURL+workerapi.Prefix+"/poll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("poll status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		OK  bool                  `json:"ok"`
		Job *workerapi.JobPayload `json:"job"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Job, nil
}

func (a *Agent) fetchBlob(ctx context.Context, handle, readURL, grant, dstPath string, exec bool) error {
	if readURL != "" {
		if err := a.fetchBlobDirect(ctx, handle, readURL, dstPath, exec); err == nil {
			return nil
		} else if grant != "" {
			a.log.Warn("presigned blob GET failed; falling back to core proxy", "handle", handle, "err", err)
		} else {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.ServerURL+workerapi.Prefix+"/blobs/"+handle, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("X-AF-Blob-Grant", grant)
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("fetch blob %s status %d: %s", handle, resp.StatusCode, string(b))
	}
	if _, _, err := a.cache.Put(handle, io.LimitReader(resp.Body, (256<<20)+1)); err != nil {
		return err
	}
	if !a.cache.Get(handle, dstPath, exec) {
		return fmt.Errorf("cached blob %s vanished before materialize", handle)
	}
	// Adjust hit counter so fetch-into-cache isn't counted as a prior hit.
	a.cache.Hits.Add(-1)
	return nil
}

func (a *Agent) fetchBlobDirect(ctx context.Context, handle, readURL, dstPath string, exec bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, readURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.blobClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("direct fetch blob %s status %d: %s", handle, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if _, _, err := a.cache.Put(handle, io.LimitReader(resp.Body, (256<<20)+1)); err != nil {
		return err
	}
	if !a.cache.Get(handle, dstPath, exec) {
		return fmt.Errorf("cached blob %s vanished before materialize", handle)
	}
	a.cache.Hits.Add(-1)
	return nil
}

func (a *Agent) requestPresignPut(ctx context.Context, grant string, items []workerapi.PresignPutRequest) (map[string]*media.PresignPutResult, error) {
	body, err := json.Marshal(map[string]any{
		"write_grant": grant,
		"blobs":       items,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ServerURL+workerapi.Prefix+"/blobs/presign-put", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("presign-put status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		OK      bool                               `json:"ok"`
		Targets map[string]*media.PresignPutResult `json:"targets"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Targets, nil
}

func (a *Agent) uploadBlobDirect(ctx context.Context, putURL string, headers map[string]string, localPath string, size int64) error {
	f, _, err := openRegularNoFollow(localPath)
	if err != nil {
		return err
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, f)
	if err != nil {
		return err
	}
	req.ContentLength = size
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := a.blobClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("direct upload status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

func (a *Agent) uploadBlob(ctx context.Context, grant, localPath, expectedHandle string) (string, int64, error) {
	f, _, err := openRegularNoFollow(localPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, a.cfg.ServerURL+workerapi.Prefix+"/blobs/"+expectedHandle, f)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("X-AF-Blob-Grant", grant)
	resp, err := a.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("upload blob status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		Handle string `json:"handle"`
		Size   int64  `json:"size"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", 0, err
	}
	return out.Handle, out.Size, nil
}

func (a *Agent) executeJob(parentCtx context.Context, job workerapi.JobPayload) {
	wsDir, err := os.MkdirTemp(a.scratchDir, "scw-ws-*")
	if err != nil {
		a.completeJob(context.Background(), job.LeaseToken, job.ID, workerqueue.StatusFailed, -1, false, false, err.Error(), "", "", nil, nil, jobUsageReport{})
		return
	}
	defer func() {
		if rerr := removeAllForce(wsDir); rerr != nil {
			a.log.Warn("failed to clean workspace scratch dir", "job_id", job.ID, "dir", wsDir, "err", rerr)
		}
	}()

	jobCtx, cancelJob := context.WithCancel(parentCtx)
	defer cancelJob()

	var tailMu sync.Mutex
	var stdoutBuf, stderrBuf []byte
	outputLimit := int64(1 << 20)
	if job.OutputLimit > 0 {
		outputLimit = min(outputLimit, job.OutputLimit)
	}
	clipped := false
	appendTail := func(dst *[]byte, p []byte) {
		tailMu.Lock()
		defer tailMu.Unlock()
		*dst = append(*dst, p...)
		if len(*dst) > int(outputLimit) {
			clipped = true
			*dst = (*dst)[:outputLimit]
		}
	}
	readTails := func() (string, string) {
		tailMu.Lock()
		defer tailMu.Unlock()
		return strings.ToValidUTF8(string(stdoutBuf), ""), strings.ToValidUTF8(string(stderrBuf), "")
	}

	stopHB := make(chan struct{})
	var hbWG sync.WaitGroup
	var cancelledByCore atomic.Bool
	var leaseLost atomic.Bool
	hbWG.Add(1)
	go func() {
		defer hbWG.Done()
		t := time.NewTicker(a.cfg.HeartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-stopHB:
				return
			case <-t.C:
				so, se := readTails()
				if len(so) > workerqueue.MaxTailBytes {
					so = so[len(so)-workerqueue.MaxTailBytes:]
				}
				if len(se) > workerqueue.MaxTailBytes {
					se = se[len(se)-workerqueue.MaxTailBytes:]
				}
				cancelFlag, herr := a.sendHeartbeat(jobCtx, job.LeaseToken, job.ID, so, se)
				if errors.Is(herr, errLeaseLost) {
					leaseLost.Store(true)
					cancelJob()
					return
				}
				if herr == nil && cancelFlag {
					cancelledByCore.Store(true)
					cancelJob()
				}
			}
		}
	}()
	stopHeartbeat := sync.OnceFunc(func() {
		close(stopHB)
		hbWG.Wait()
	})
	defer stopHeartbeat()

	type hydratedBase struct {
		handle     string
		exec       bool
		manifestTs int64
		stamp      fileStamp
		hasStamp   bool
	}
	baseByPath := make(map[string]hydratedBase, len(job.Manifest))

	for _, e := range job.Manifest {
		clean := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(e.Path, "/")))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
			stopHeartbeat()
			a.completeJob(context.Background(), job.LeaseToken, job.ID, workerqueue.StatusFailed, -1, false, false, fmt.Sprintf("invalid manifest path %q", e.Path), "", "", nil, nil, jobUsageReport{})
			return
		}
		dst := filepath.Join(wsDir, clean)
		if !a.cache.Get(e.Handle, dst, e.Exec) {
			grant := job.ReadGrants[e.Handle]
			readURL := job.ReadURLs[e.Handle]
			if err := a.fetchBlob(jobCtx, e.Handle, readURL, grant, dst, e.Exec); err != nil {
				stopHeartbeat()
				if leaseLost.Load() {
					return
				}
				if cancelledByCore.Load() || parentCtx.Err() != nil {
					a.completeJob(context.Background(), job.LeaseToken, job.ID, workerqueue.StatusCancelled, -1, false, false, "cancelled", "", "", nil, nil, jobUsageReport{})
					return
				}
				a.completeJob(context.Background(), job.LeaseToken, job.ID, workerqueue.StatusFailed, -1, false, false, err.Error(), "", "", nil, nil, jobUsageReport{})
				return
			}
		}
		if e.Ts > 0 {
			ts := time.Unix(e.Ts, 0)
			_ = os.Chtimes(dst, ts, ts)
		}
		hb := hydratedBase{
			handle:     e.Handle,
			exec:       e.Exec,
			manifestTs: e.Ts,
		}
		if st, serr := os.Lstat(dst); serr == nil {
			hb.stamp = stampFromInfo(st)
			hb.hasStamp = true
		}
		baseByPath[e.Path] = hb
	}
	hydratedAt := time.Now()

	timeout := time.Duration(job.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(jobCtx, timeout)
	defer cancelRun()

	onOutput := func(stream string, p []byte) {
		if stream == "stderr" {
			appendTail(&stderrBuf, p)
		} else {
			appendTail(&stdoutBuf, p)
		}
	}

	startTime := time.Now()
	res, netStats, runErr := a.runSandbox(runCtx, job, wsDir, onOutput)
	wallMS := sandbox.DurationMS(time.Since(startTime))
	usage := jobUsageReport{
		WallTimeMS:   wallMS,
		IngressBytes: netStats.IngressBytes,
		EgressBytes:  netStats.EgressBytes,
	}
	if res != nil {
		if res.Duration > 0 {
			usage.WallTimeMS = sandbox.DurationMS(res.Duration)
		}
		usage.CPUTimeMS = sandbox.DurationMS(res.CPUTime)
		usage.PeakMemBytes = res.PeakMemoryBytes
		usage.OOMKilled = res.OOMKilled
		if len(stdoutBuf) == 0 && res.Stdout != "" {
			appendTail(&stdoutBuf, []byte(res.Stdout))
		}
		if len(stderrBuf) == 0 && res.Stderr != "" {
			appendTail(&stderrBuf, []byte(res.Stderr))
		}
	}
	so, se := readTails()

	if leaseLost.Load() {
		stopHeartbeat()
		return
	}
	if cancelledByCore.Load() || parentCtx.Err() != nil {
		stopHeartbeat()
		a.completeJob(context.Background(), job.LeaseToken, job.ID, workerqueue.StatusCancelled, -1, false, false, "cancelled", so, se, nil, nil, usage)
		return
	}

	// Scan workspace against base manifest and collect ONLY mutated/new blobs.
	ignore := workspace.NewIgnore(job.Ignore)
	seenPaths := map[string]bool{}
	type pendingBlob struct {
		relPath   string
		localPath string
		handle    string
		size      int64
		exec      bool
	}
	var pending []pendingBlob
	scanned := 0
	var scanBytes int64
	walkErr := filepath.WalkDir(wsDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || path == wsDir {
			return werr
		}
		scanned++
		if scanned > 100000 {
			return fmt.Errorf("workspace entry limit exceeded")
		}
		rel, _ := filepath.Rel(wsDir, path)
		relSlash := filepath.ToSlash(rel)
		// Never follow symlinks or open FIFOs/sockets/devices planted by untrusted jobs.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if ignore.Match(relSlash, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type() != 0 && !d.Type().IsRegular() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > (1<<30)-scanBytes {
			return fmt.Errorf("workspace scan limit exceeded")
		}
		scanBytes += info.Size()
		seenPaths[relSlash] = true
		execBit := info.Mode().Perm()&0o111 != 0
		if prev, ok := baseByPath[relSlash]; ok && prev.hasStamp && prev.exec == execBit &&
			prev.manifestTs > 0 && hydratedAt.Unix()-prev.manifestTs >= 2 {
			cur := stampFromInfo(info)
			sameMeta := cur.size == prev.stamp.size && cur.modTimeNS == prev.stamp.modTimeNS
			if sameMeta && prev.stamp.hasUnixMeta && cur.hasUnixMeta {
				sameMeta = cur.ino == prev.stamp.ino && cur.ctimeSec == prev.stamp.ctimeSec && cur.ctimeNS == prev.stamp.ctimeNS
			}
			if sameMeta {
				a.fastPathSkips.Add(1)
				return nil
			}
		}
		handle, size, herr := hashFile(path)
		if herr != nil {
			if errors.Is(herr, errNotRegularFile) {
				delete(seenPaths, relSlash)
				return nil
			}
			return herr
		}
		if prev, ok := baseByPath[relSlash]; ok && prev.handle == handle && prev.exec == execBit {
			return nil // unchanged!
		}
		pending = append(pending, pendingBlob{
			relPath:   relSlash,
			localPath: path,
			handle:    handle,
			size:      size,
			exec:      execBit,
		})
		return nil
	})

	var targets map[string]*media.PresignPutResult
	if walkErr == nil && job.PresignPut && len(pending) > 0 {
		reqs := make([]workerapi.PresignPutRequest, 0, len(pending))
		seenReq := make(map[string]bool, len(pending))
		for _, item := range pending {
			if seenReq[item.handle] {
				continue
			}
			seenReq[item.handle] = true
			reqs = append(reqs, workerapi.PresignPutRequest{
				Handle: item.handle,
				Size:   item.size,
				MIME:   "application/octet-stream",
			})
		}
		tmap, perr := a.requestPresignPut(context.Background(), job.WriteGrant, reqs)
		if perr != nil {
			a.log.Warn("batch presign-put failed; falling back to core proxy", "job_id", job.ID, "err", perr)
		} else {
			targets = tmap
		}
	}

	var added []workerqueue.AddedEntry
	uploadErr := walkErr
	if uploadErr == nil {
		uploadedHandles := make(map[string]bool, len(pending))
		for _, item := range pending {
			if !uploadedHandles[item.handle] {
				uploadedDirect := false
				if target := targets[item.handle]; target != nil {
					if target.Exists {
						uploadedDirect = true
					} else if target.URL != "" {
						if derr := a.uploadBlobDirect(context.Background(), target.URL, target.Headers, item.localPath, item.size); derr != nil {
							a.log.Warn("presigned blob PUT failed; falling back to core proxy", "handle", item.handle, "err", derr)
						} else {
							uploadedDirect = true
						}
					}
				}
				if !uploadedDirect {
					if _, _, perr := a.uploadBlob(context.Background(), job.WriteGrant, item.localPath, item.handle); perr != nil {
						uploadErr = perr
						break
					}
				}
				uploadedHandles[item.handle] = true
				if rf, _, oerr := openRegularNoFollow(item.localPath); oerr == nil {
					_, _, _ = a.cache.Put(item.handle, rf)
					_ = rf.Close()
				}
			}
			added = append(added, workerqueue.AddedEntry{
				Path:   item.relPath,
				Handle: item.handle,
				MIME:   "application/octet-stream",
				Size:   item.size,
				Exec:   item.exec,
			})
		}
	}
	var deleted []string
	for p := range baseByPath {
		if !seenPaths[p] {
			deleted = append(deleted, p)
		}
	}

	status := workerqueue.StatusCompleted
	exitCode := 0
	timedOut, truncated := false, false
	errMsg := ""
	if res != nil {
		exitCode = res.ExitCode
		timedOut = res.TimedOut
		truncated = res.Truncated
	}
	truncated = truncated || clipped
	if walkErr != nil {
		deleted = nil
	}
	if uploadErr != nil && runErr == nil {
		runErr = uploadErr
	}
	if runErr != nil {
		status = workerqueue.StatusFailed
		errMsg = runErr.Error()
		if exitCode == 0 {
			exitCode = -1
		}
	}
	stopHeartbeat()
	a.completeJob(context.Background(), job.LeaseToken, job.ID, status, exitCode, timedOut, truncated, errMsg, so, se, added, deleted, usage)
}

type jobUsageReport struct {
	CPUTimeMS    int64
	WallTimeMS   int64
	PeakMemBytes int64
	OOMKilled    bool
	IngressBytes int64
	EgressBytes  int64
}

func effectiveJobMemory(jobMem, workerMax int64) int64 {
	if workerMax > 0 && (jobMem <= 0 || jobMem > workerMax) {
		return workerMax
	}
	return jobMem
}

func minPositiveInt64(a, b int64) int64 {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}

func (a *Agent) runSandbox(ctx context.Context, job workerapi.JobPayload, wsDir string, onOutput func(string, []byte)) (*sandbox.Result, netstack.Stats, error) {
	var netNSPath, resolvConf string
	var jobNet JobNetworkHandle
	var specNetPolicy *sandbox.NetworkPolicy
	if strings.EqualFold(strings.TrimSpace(job.Network), "public") {
		jobPolicy := a.cfg.NetPolicy
		if strings.TrimSpace(job.NetPolicyJSON) != "" {
			var jobGuard netguard.Policy
			if uerr := json.Unmarshal([]byte(job.NetPolicyJSON), &jobGuard); uerr != nil {
				return nil, netstack.Stats{}, fmt.Errorf("worker: invalid job net_policy_json: %w", uerr)
			}
			// Worker's CLI network configuration acts as the upper ceiling; job ACL can only narrow it.
			workerGuard := jobPolicy.NetGuard
			if len(jobPolicy.AllowedPorts) > 0 && len(workerGuard.AllowPorts) == 0 {
				workerGuard.AllowPorts = jobPolicy.AllowedPorts
			}
			if jobPolicy.AllowUDP {
				workerGuard.AllowUDP = true
			}
			if jobPolicy.MaxConns > 0 && workerGuard.MaxConns == 0 {
				workerGuard.MaxConns = jobPolicy.MaxConns
			}
			if jobPolicy.MaxEgressBytes > 0 && workerGuard.MaxEgressBytes == 0 {
				workerGuard.MaxEgressBytes = jobPolicy.MaxEgressBytes
			}
			if jobPolicy.MaxIngressBytes > 0 && workerGuard.MaxIngressBytes == 0 {
				workerGuard.MaxIngressBytes = jobPolicy.MaxIngressBytes
			}
			if jobPolicy.MaxTotalBytes > 0 && workerGuard.MaxTotalBytes == 0 {
				workerGuard.MaxTotalBytes = jobPolicy.MaxTotalBytes
			}
			narrowed := workerGuard.Narrow(jobGuard)
			if a.cfg.AllowNetEgressOptOut && jobGuard.EgressDirect {
				narrowed.Egress = netguard.EgressConfig{}
				narrowed.EgressDirect = true
			}
			jobPolicy.NetGuard = narrowed
			jobPolicy.AllowedPorts = narrowed.AllowPorts
			jobPolicy.AllowUDP = jobPolicy.AllowUDP && narrowed.AllowUDP
		}
		if job.MaxBandwidthBytes > 0 {
			jobPolicy.MaxTotalBytes = minPositiveInt64(jobPolicy.MaxTotalBytes, job.MaxBandwidthBytes)
		}
		useMSBNet := a.cfg.NetFactory == nil && runtime.GOOS != "linux" && strings.EqualFold(a.cfg.Provider, "microsandbox")
		if useMSBNet {
			if jobPolicy.NetGuard.Egress.HasTransport() {
				return nil, netstack.Stats{}, fmt.Errorf("worker: non-linux microsandbox cannot enforce configured egress interface, local_addr, or proxy")
			}
			dnsServers := jobPolicy.DNSServers
			if len(dnsServers) == 0 && len(jobPolicy.NetGuard.Egress.DNSServers) > 0 {
				dnsServers = jobPolicy.NetGuard.Egress.DNSServers
			}
			specNetPolicy = &sandbox.NetworkPolicy{
				Guard:      jobPolicy.NetGuard,
				DNSServers: dnsServers,
			}
		} else {
			factory := a.cfg.NetFactory
			if factory == nil {
				factory = NewJobNetwork
			}
			var nerr error
			jobNet, nerr = factory(jobPolicy, a.log)
			if nerr != nil {
				return nil, netstack.Stats{}, nerr
			}
			defer func() { _ = jobNet.Close() }()
			netNSPath = jobNet.NetNSPath()
			resolvConf = jobNet.ResolvConf()
		}
	}

	effectiveMem := effectiveJobMemory(job.MemBytes, a.cfg.MaxJobMemoryBytes)
	jobCopy := job
	jobCopy.MemBytes = effectiveMem

	vars := make(map[string]string, len(job.Env)+4)
	rootfs := ""
	// Root filesystem paths are local to the worker. Never mount a path from the job.
	image := strings.TrimSpace(job.Image)
	if image != "" {
		if _, err := sandbox.ParseImageRef(image); err != nil {
			return nil, netstack.Stats{}, err
		}
	}
	if rootfs == "" && image != "" && a.cfg.SandboxEnvs != nil {
		resolvedEnv, rerr := a.cfg.SandboxEnvs.ResolveSpec(ctx, sandbox.EnvSpec{Image: image, Rootfs: rootfs})
		if rerr != nil {
			return nil, netstack.Stats{}, rerr
		}
		for k, v := range resolvedEnv.Env {
			vars[k] = v
		}
		if resolvedEnv.Rootfs != "" {
			rootfs = resolvedEnv.Rootfs
		}
	}
	if rootfs == "" && image == "" && strings.TrimSpace(a.cfg.DefaultRootfs) != "" {
		rootfs = strings.TrimSpace(a.cfg.DefaultRootfs)
	}
	for k, v := range job.Env {
		vars[k] = v
	}

	spec := sandbox.Spec{
		ID:        job.ID,
		Command:   job.Command,
		Env:       vars,
		Image:     image,
		Rootfs:    rootfs,
		Workspace: wsDir,
		WorkDir:   job.WorkDir,
		Timeout:   time.Duration(job.TimeoutMS) * time.Millisecond,
		Limits: sandbox.Limits{
			OutputBytes: job.OutputLimit,
			TmpBytes:    job.TmpLimit,
			MemoryBytes: effectiveMem,
			CPUs:        job.CPULimit,
			PIDs:        job.PIDsLimit,
		},
		Network:    job.Network,
		NetNSPath:  netNSPath,
		ResolvConf: resolvConf,
		NetPolicy:  specNetPolicy,
		OnOutput:   onOutput,
	}
	if link, ok := jobNet.(interface{ GuestLink() *os.File }); ok {
		spec.GuestLink = link.GuestLink()
	}
	var nixProf *nixpkg.Profile
	if len(job.Packages) > 0 {
		if a.cfg.Nix == nil {
			return nil, netstack.Stats{}, fmt.Errorf("worker: job %s requires packages %v, but Nix package engine is disabled on this worker", job.ID, job.Packages)
		}
		prof, nerr := a.cfg.Nix.Resolve(ctx, job.Packages)
		if nerr != nil {
			return nil, netstack.Stats{}, nerr
		}
		nixProf = prof
		nixpkg.ApplyToSpec(&spec, prof)
	}
	if nixProf == nil || !nixProf.IncludesShims {
		if a.shimsImage != "" {
			nixpkg.ApplyShimsImageToSpec(&spec, a.shimsImage)
		} else if a.shimsDir != "" {
			nixpkg.ApplyShimsToSpec(&spec, a.shimsDir, a.cfg.Provider)
		}
	}
	jobCopy.Env = spec.Env
	jobCopy.Rootfs = spec.Rootfs

	var res *sandbox.Result
	var runErr error
	if a.cfg.Runner != nil {
		res, runErr = a.cfg.Runner(ctx, ExecRequest{
			Job:        jobCopy,
			WorkDir:    wsDir,
			Rootfs:     spec.Rootfs,
			Binds:      spec.Binds,
			NetNSPath:  netNSPath,
			ResolvConf: resolvConf,
			OnOutput:   onOutput,
		})
	} else if a.cfg.SandboxRunner == nil {
		runErr = fmt.Errorf("worker: no sandbox runner configured")
	} else {
		res, runErr = a.cfg.SandboxRunner.Run(ctx, spec)
	}

	var netStats netstack.Stats
	if jobNet != nil {
		_ = jobNet.Close()
		netStats = jobNet.Stats()
		a.log.Info("job network summary",
			"job_id", job.ID,
			"egress_bytes", netStats.EgressBytes,
			"ingress_bytes", netStats.IngressBytes,
			"blocked_conns", netStats.BlockedConns,
			"blocked_dns", netStats.BlockedDNS,
			"total_conns", netStats.TotalConns,
		)
	}
	return res, netStats, runErr
}

var errLeaseLost = errors.New("worker lease lost")

func (a *Agent) sendHeartbeat(ctx context.Context, lease, jobID, stdoutTail, stderrTail string) (bool, error) {
	body, _ := json.Marshal(map[string]any{
		"lease_token": lease, "worker_id": a.cfg.WorkerID,
		"stdout_tail": stdoutTail,
		"stderr_tail": stderrTail,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ServerURL+workerapi.Prefix+"/jobs/"+jobID+"/heartbeat", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusGone:
		a.log.Warn("worker heartbeat lease rejected", "job", jobID, "status", resp.StatusCode)
		return false, errLeaseLost
	case http.StatusOK:
	default:
		return false, fmt.Errorf("heartbeat HTTP %d", resp.StatusCode)
	}
	var out struct {
		OK     bool `json:"ok"`
		Cancel bool `json:"cancel"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out)
	return out.Cancel, nil
}

func (a *Agent) completeJob(ctx context.Context, lease, jobID, status string, exitCode int, timedOut, truncated bool, errMsg, stdoutTail, stderrTail string, added []workerqueue.AddedEntry, deleted []string, usage jobUsageReport) {
	body, _ := json.Marshal(map[string]any{
		"lease_token": lease, "worker_id": a.cfg.WorkerID,
		"status":         status,
		"exit_code":      exitCode,
		"timed_out":      timedOut,
		"truncated":      truncated,
		"error":          errMsg,
		"stdout_tail":    stdoutTail,
		"stderr_tail":    stderrTail,
		"added":          added,
		"deleted":        deleted,
		"cpu_ms":         usage.CPUTimeMS,
		"cpu_time_ms":    usage.CPUTimeMS,
		"wall_time_ms":   usage.WallTimeMS,
		"peak_mem_bytes": usage.PeakMemBytes,
		"oom_killed":     usage.OOMKilled,
		"ingress_bytes":  usage.IngressBytes,
		"egress_bytes":   usage.EgressBytes,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ServerURL+workerapi.Prefix+"/jobs/"+jobID+"/complete", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func hashFile(path string) (string, int64, error) {
	f, _, err := openRegularNoFollow(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return "media:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

// removeAllForce removes dir, falling back to a symlink-safe chmod pass when
// read-only build trees (e.g. Go pkg/mod 0555 dirs or Bazel outputs) cause
// os.RemoveAll to fail with permission errors.
func removeAllForce(dir string) error {
	if err := os.RemoveAll(dir); err == nil {
		return nil
	}
	chmodTreeNoFollow(dir)
	err := os.RemoveAll(dir)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	for _, d := range []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond, 200 * time.Millisecond} {
		time.Sleep(d)
		if rerr := os.RemoveAll(dir); rerr == nil {
			return nil
		} else {
			err = rerr
		}
	}
	return err
}

func chmodTreeNoFollow(dir string) {
	_ = os.Chmod(dir, 0o700)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if e.IsDir() {
			chmodTreeNoFollow(full)
		} else if e.Type().IsRegular() {
			_ = os.Chmod(full, 0o600)
		}
	}
}
