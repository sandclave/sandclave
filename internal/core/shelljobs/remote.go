package shelljobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
)

func (s *Service) enqueueRemote(ctx context.Context, req Request, p plan) (string, error) {
	envSpec, ok := s.envs.Spec(p.environment)
	if !ok {
		return "", fmt.Errorf("shell: unknown environment %q", p.environment)
	}
	entries, err := s.fm.List(ctx, p.scope, p.project, "")
	if err != nil {
		return "", fmt.Errorf("shell: list project %q: %w", p.project, err)
	}
	manifest := make([]files.Entry, 0, len(entries))
	baseRevs := make(map[string]int64, len(entries))
	for _, e := range entries {
		if p.ignore.Match(e.Path, false) {
			continue
		}
		manifest = append(manifest, e)
		baseRevs[e.Path] = e.Revision
	}
	vars := make(map[string]string, len(envSpec.Env)+len(p.env))
	for k, v := range envSpec.Env {
		vars[k] = v
	}
	for k, v := range p.env {
		vars[k] = v
	}
	agent, sessKey, _ := strings.Cut(req.Owner, "|")
	if req.Agent != "" {
		agent = req.Agent
	}
	metrics.Inc("sandclave_shell_jobs_started")
	wbFiles := p.writeBack.MaxFiles
	if wbFiles <= 0 {
		wbFiles = s.cfg.WriteBack.MaxFiles
	}
	wbBytes := p.writeBack.MaxBytes
	if wbBytes <= 0 {
		wbBytes = s.cfg.WriteBack.MaxBytes
	}
	tkey := p.tenantID
	if tkey == "" {
		tkey = tenantIDFor(req.UserUUID, p.scope)
	}
	var netPolicyJSON string
	if p.netPolicy != nil {
		b, merr := json.Marshal(p.netPolicy)
		if merr != nil {
			return "", fmt.Errorf("shell: encode net policy: %w", merr)
		}
		netPolicyJSON = string(b)
	}
	id, err := s.wq.Enqueue(ctx, workerqueue.EnqueueRequest{
		Owner:                   req.Owner,
		Agent:                   agent,
		SessionKey:              sessKey,
		UserUUID:                req.UserUUID,
		MembershipUUID:          req.MembershipUUID,
		TenantKey:               tkey,
		Profile:                 req.Profile.Project,
		Environment:             p.environment,
		Scope:                   p.scope,
		Project:                 p.project,
		Command:                 req.Command,
		Env:                     vars,
		Image:                   envSpec.Image,
		Rootfs:                  envSpec.Rootfs,
		Labels:                  p.labels,
		Manifest:                manifest,
		BaseRevisions:           baseRevs,
		Ignore:                  p.ignorePatterns,
		WorkDir:                 p.workdir,
		Network:                 p.network,
		NetPolicyJSON:           netPolicyJSON,
		MemBytes:                p.limits.MemoryBytes,
		CPULimit:                p.limits.CPUs,
		TimeoutMS:               p.timeout.Milliseconds(),
		QueueTimeoutMS:          p.queueWait.Milliseconds(),
		OutputLimit:             p.limits.OutputBytes,
		PIDsLimit:               p.limits.PIDs,
		TmpLimit:                p.limits.TmpBytes,
		WriteBackFiles:          wbFiles,
		WriteBackBytes:          wbBytes,
		Background:              req.Background,
		MaxBandwidthBytes:       p.maxBandwidthBytes,
		MaxTenantMemBytes:       p.policy.MaxMemoryBytes,
		MaxTenantConcurrentJobs: p.policy.MaxConcurrentJobs,
		MaxTenantQueuedJobs:     p.policy.MaxQueuedJobs,
	})
	if err == nil && s.onRemoteQueued != nil {
		s.onRemoteQueued()
	}
	return id, err
}

func (s *Service) runRemoteSync(ctx context.Context, req Request, p plan) (*Result, error) {
	enqueuedAt := time.Now()
	id, err := s.enqueueRemote(ctx, req, p)
	if err != nil {
		return nil, err
	}
	wait := p.queueWait
	if wait <= 0 {
		wait = s.cfg.QueueTimeout
	}
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	for {
		rec, err := s.wq.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if rec != nil && rec.Status == workerqueue.StatusQueued && wait > 0 && time.Since(enqueuedAt) > wait {
			_, _ = s.wq.RequestCancel(context.Background(), id)
			metrics.Inc("sandclave_shell_jobs_queue_timeouts")
			return nil, fmt.Errorf("shell: timed out waiting for a remote sandbox slot after %s", wait)
		}
		if rec != nil && isTerminalRemoteStatus(rec.Status) {
			_, res, err := s.CommitRemote(context.Background(), rec)
			if err != nil {
				return nil, err
			}
			if rec.Status == workerqueue.StatusCancelled {
				return nil, context.Canceled
			}
			if rec.Status == workerqueue.StatusFailed && rec.Error != "" {
				metrics.Inc("sandclave_shell_jobs_failed")
				errOut := errors.New(rec.Error)
				if res.Changes != nil && len(res.Changes.Changed)+len(res.Changes.Deleted) > 0 {
					errOut = fmt.Errorf("%w (%d file(s) it had already changed were kept)", errOut, len(res.Changes.Changed)+len(res.Changes.Deleted))
				}
				return nil, errOut
			}
			if rec.TimedOut {
				metrics.Inc("sandclave_shell_jobs_timed_out")
			}
			return res, nil
		}
		select {
		case <-ctx.Done():
			_, _ = s.wq.RequestCancel(context.Background(), id)
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func isTerminalRemoteStatus(st string) bool {
	return st == workerqueue.StatusCompleted || st == workerqueue.StatusFailed || st == workerqueue.StatusCancelled
}

// CommitRemote commits a finished remote job's file delta with CAS revision
// checks (claiming commit ownership once) and returns its Job + Result view.
func (s *Service) CommitRemote(ctx context.Context, rec *workerqueue.JobRecord) (Job, *Result, error) {
	changes := &workspace.Changes{
		Changed:   []string{},
		Deleted:   []string{},
		Conflicts: []string{},
		Skipped:   []workspace.Skip{},
	}
	claimed, err := s.wq.MarkCommitted(ctx, rec.ID)
	if err != nil {
		return s.jobFromRecordWithChanges(rec, changes), nil, err
	}
	if claimed && rec.Status != workerqueue.StatusCancelled && s.fm != nil {
		// Apply deletions before additions so renames / replacements free tenant
		// storage quota before new objects are checked against the cap.
		for _, delPath := range rec.Deleted {
			baseRev, hadBase := rec.BaseRevisions[delPath]
			cur, gerr := s.fm.Get(ctx, rec.Scope, rec.Project, delPath)
			if errors.Is(gerr, files.ErrNotFound) {
				continue
			}
			if gerr != nil {
				return s.jobFromRecordWithChanges(rec, changes), nil, gerr
			}
			if cur != nil && (!hadBase || cur.Revision != baseRev) {
				changes.Conflicts = append(changes.Conflicts, delPath)
				continue
			}
			if derr := s.fm.Delete(ctx, rec.Scope, rec.Project, delPath); derr != nil {
				return s.jobFromRecordWithChanges(rec, changes), nil, derr
			}
			changes.Deleted = append(changes.Deleted, delPath)
		}
		maxFiles := rec.WriteBackFiles
		if maxFiles <= 0 {
			maxFiles = s.cfg.WriteBack.MaxFiles
		}
		maxBytes := rec.WriteBackBytes
		if maxBytes <= 0 {
			maxBytes = s.cfg.WriteBack.MaxBytes
		}
		var totalBytes int64
		written := 0
		for _, a := range rec.Added {
			if maxFiles > 0 && written >= maxFiles {
				changes.Skipped = append(changes.Skipped, workspace.Skip{Path: a.Path, Reason: "write_back max_files exceeded"})
				continue
			}
			if maxBytes > 0 && totalBytes+a.Size > maxBytes {
				changes.Skipped = append(changes.Skipped, workspace.Skip{Path: a.Path, Reason: "write_back max_bytes exceeded"})
				continue
			}
			baseRev, hadBase := rec.BaseRevisions[a.Path]
			cur, gerr := s.fm.Get(ctx, rec.Scope, rec.Project, a.Path)
			switch {
			case gerr == nil && cur != nil:
				if !hadBase || cur.Revision != baseRev {
					changes.Conflicts = append(changes.Conflicts, a.Path)
					continue
				}
			case errors.Is(gerr, files.ErrNotFound):
				if hadBase {
					changes.Conflicts = append(changes.Conflicts, a.Path)
					continue
				}
			case gerr != nil:
				return s.jobFromRecordWithChanges(rec, changes), nil, gerr
			}
			if _, perr := s.fm.PutHandleFile(ctx, rec.Scope, rec.Project, a.Path, a.Handle, a.MIME, a.Size, a.Exec); perr != nil {
				if errors.Is(perr, files.ErrStorageQuota) {
					changes.Skipped = append(changes.Skipped, workspace.Skip{Path: a.Path, Reason: "over the tenant's storage limit"})
					continue
				}
				return s.jobFromRecordWithChanges(rec, changes), nil, perr
			}
			if s.media != nil && a.Handle != "" {
				_ = s.media.Grant(ctx, rec.Scope, a.Handle, "shell")
			}
			changes.Changed = append(changes.Changed, a.Path)
			written++
			totalBytes += a.Size
		}
		sort.Strings(changes.Changed)
		sort.Strings(changes.Deleted)
		sort.Strings(changes.Conflicts)
		if cj, merr := json.Marshal(changes); merr == nil {
			_ = s.wq.SaveCommitChanges(ctx, rec.ID, string(cj))
		}
	} else if !claimed {
		for i := 0; i < 40; i++ {
			cur, gerr := s.wq.Get(ctx, rec.ID)
			if gerr == nil && cur != nil && (cur.CommitState == 2 || cur.ChangesJSON != "") {
				if cur.ChangesJSON != "" {
					_ = json.Unmarshal([]byte(cur.ChangesJSON), changes)
				}
				rec = cur
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	wallMS := rec.WallTimeMS
	if wallMS <= 0 && rec.StartedAt > 0 && rec.FinishedAt >= rec.StartedAt {
		wallMS = rec.FinishedAt - rec.StartedAt
	}
	var dur time.Duration
	if wallMS > 0 {
		dur = time.Duration(wallMS) * time.Millisecond
	}
	job := s.jobFromRecordWithChanges(rec, changes)
	if claimed {
		if s.onUsage != nil {
			memMBMS := runtime.ComputeMemoryMBMS(rec.MemBytes, wallMS)
			s.onUsage(JobUsage{
				JobID:        rec.ID,
				TenantID:     tenantIDFor(rec.UserUUID, rec.Scope),
				Scope:        rec.Scope,
				Agent:        rec.Agent,
				Environment:  rec.Environment,
				Provider:     "remote",
				CPUTimeMS:    rec.CPUMS,
				WallTimeMS:   wallMS,
				MemBytes:     rec.MemBytes,
				PeakMemBytes: rec.PeakMemBytes,
				MemoryMBMS:   memMBMS,
				IngressBytes: rec.IngressBytes,
				EgressBytes:  rec.EgressBytes,
				ExitCode:     rec.ExitCode,
				TimedOut:     rec.TimedOut,
				OOMKilled:    rec.OOMKilled,
				OK:           rec.Error == "" && !rec.TimedOut && !rec.OOMKilled && rec.ExitCode == 0,
			})
		}
		if rec.Background && s.onRemoteDone != nil {
			s.onRemoteDone(rec, job)
		}
	}
	res := &Result{
		ExitCode:    rec.ExitCode,
		Stdout:      rec.StdoutTail,
		Stderr:      rec.StderrTail,
		Duration:    dur,
		TimedOut:    rec.TimedOut,
		Truncated:   rec.Truncated,
		Project:     rec.Project,
		Environment: rec.Environment,
		Changes:     changes,
	}
	return job, res, nil
}

// HandleRemoteComplete is invoked when a worker finishes a job; it commits
// workspace changes and wakes the owning session once.
func (s *Service) HandleRemoteComplete(ctx context.Context, jobID string) error {
	if s.wq == nil {
		return nil
	}
	rec, err := s.wq.Get(ctx, jobID)
	if err != nil || rec == nil {
		return err
	}
	if rec.Committed {
		return nil
	}
	job, _, err := s.CommitRemote(ctx, rec)
	if err != nil {
		return err
	}
	s.bg.mu.Lock()
	cb := s.bg.remoteCallbacks[jobID]
	delete(s.bg.remoteCallbacks, jobID)
	s.bg.mu.Unlock()
	if cb != nil {
		cb(job)
	}
	return nil
}

func (s *Service) jobFromRecord(rec *workerqueue.JobRecord) Job {
	return s.jobFromRecordWithChanges(rec, nil)
}

func (s *Service) jobFromRecordWithChanges(rec *workerqueue.JobRecord, changes *workspace.Changes) Job {
	state := JobRunning
	switch rec.Status {
	case workerqueue.StatusCompleted:
		state = JobFinished
	case workerqueue.StatusFailed:
		if rec.TimedOut && rec.Error == "" {
			state = JobFinished
		} else {
			state = JobFailed
		}
	case workerqueue.StatusCancelled:
		state = JobCancelled
	}
	var durMS int64
	if rec.StartedAt > 0 && rec.FinishedAt >= rec.StartedAt {
		durMS = rec.FinishedAt - rec.StartedAt
	}
	return Job{
		ID:         rec.ID,
		Owner:      rec.Owner,
		Project:    rec.Project,
		Command:    clip(rec.Command, 512),
		State:      state,
		Instance:   rec.WorkerID,
		StartedAt:  rec.CreatedAt / 1000,
		EndedAt:    rec.FinishedAt / 1000,
		Beat:       time.Now().Unix(),
		ExitCode:   rec.ExitCode,
		TimedOut:   rec.TimedOut,
		Truncated:  rec.Truncated,
		DurationMS: durMS,
		Stdout:     rec.StdoutTail,
		Stderr:     rec.StderrTail,
		Error:      rec.Error,
		Changes:    changes,
	}
}
