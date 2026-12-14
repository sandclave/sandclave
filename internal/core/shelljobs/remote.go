package shelljobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		Packages:                p.packages,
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
		if rec != nil && rec.Status == workerqueue.StatusQueued && rec.StartedAt == 0 && wait > 0 && time.Since(enqueuedAt) > wait {
			_, _ = s.wq.RequestCancel(context.Background(), id)
			metrics.Inc("sandclave_shell_jobs_queue_timeouts")
			return nil, fmt.Errorf("shell: timed out waiting for a remote sandbox slot after %s", wait)
		}
		if rec != nil && !isTerminalRemoteStatus(rec.Status) && rec.StartedAt > 0 {
			execLimit := p.timeout
			if execLimit <= 0 {
				execLimit = s.cfg.Timeout
			}
			if execLimit <= 0 {
				execLimit = 2 * time.Minute
			}
			execLimit += workerqueue.DefaultLeaseTTL + 15*time.Second
			if time.Since(time.UnixMilli(rec.StartedAt)) > execLimit {
				_, _ = s.wq.RequestCancel(context.Background(), id)
				metrics.Inc("sandclave_shell_jobs_timed_out")
				return nil, fmt.Errorf("shell: remote job timed out waiting for worker completion after %s", execLimit)
			}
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

// isBrowserWorkerLabels reports whether a remote shell job targets a
// visitor-hosted browser worker (e.g. "unkernel" or "browser:<cell>").
// Browser workers execute on the visitor's own device and report untrusted
// client-side timing, so they must neither consume server CPU/memory caps
// nor enter trusted server-side compute billing.
func isBrowserWorkerLabels(labels []string) bool {
	for _, l := range labels {
		clean := strings.ToLower(strings.TrimSpace(l))
		if clean == "unkernel" || strings.HasPrefix(clean, "cell:") || strings.HasPrefix(clean, "browser:") {
			return true
		}
	}
	return false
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
	var claimed bool
	for attempt := 0; attempt < 2; attempt++ {
		var err error
		claimed, err = s.wq.MarkCommitted(ctx, rec.ID)
		if err != nil {
			return s.jobFromRecordWithChanges(rec, changes), nil, err
		}
		if claimed {
			ch := s.beginCommitWait(rec.ID)
			defer s.endCommitWait(rec.ID, ch)
			if rec.Status != workerqueue.StatusCancelled && s.fm != nil {
				maxFiles := rec.WriteBackFiles
				if maxFiles <= 0 {
					maxFiles = s.cfg.WriteBack.MaxFiles
				}
				maxBytes := rec.WriteBackBytes
				if maxBytes <= 0 {
					maxBytes = s.cfg.WriteBack.MaxBytes
				}
				adds := make([]files.DeltaAdd, 0, len(rec.Added))
				for _, a := range rec.Added {
					adds = append(adds, files.DeltaAdd{
						Path:   a.Path,
						Handle: a.Handle,
						MIME:   a.MIME,
						Size:   a.Size,
						Exec:   a.Exec,
					})
				}
				deltaRes, derr := s.fm.ApplyDelta(ctx, rec.Scope, rec.Project, files.DeltaOptions{
					BaseRevisions: rec.BaseRevisions,
					Deleted:       rec.Deleted,
					Added:         adds,
					MaxFiles:      maxFiles,
					MaxBytes:      maxBytes,
				})
				if derr != nil {
					_ = s.wq.ResetCommitted(context.Background(), rec.ID)
					return s.jobFromRecordWithChanges(rec, changes), nil, derr
				}
				changes.Changed = deltaRes.Changed
				changes.Deleted = deltaRes.Deleted
				changes.Conflicts = deltaRes.Conflicts
				for _, sk := range deltaRes.Skipped {
					changes.Skipped = append(changes.Skipped, workspace.Skip{Path: sk.Path, Reason: sk.Reason})
				}
				if s.media != nil {
					for _, h := range deltaRes.ChangedHandles {
						if h != "" {
							_ = s.media.Grant(ctx, rec.Scope, h, "shell")
						}
					}
				}
			}
			if cj, merr := json.Marshal(changes); merr == nil {
				_ = s.wq.SaveCommitChanges(ctx, rec.ID, string(cj))
			} else {
				_ = s.wq.SaveCommitChanges(ctx, rec.ID, "{}")
			}
			break
		}

		// Another goroutine/node claimed commit; wait for completion or retry if it failed.
		waitDeadline := time.NewTimer(5 * time.Second)
		backoff := 10 * time.Millisecond
		needRetry := false
	waitLoop:
		for {
			cur, gerr := s.wq.Get(ctx, rec.ID)
			if gerr == nil && cur != nil {
				if cur.CommitState == 2 || cur.ChangesJSON != "" {
					if cur.ChangesJSON != "" {
						_ = json.Unmarshal([]byte(cur.ChangesJSON), changes)
					}
					rec = cur
					break waitLoop
				}
				if cur.CommitState == 0 {
					rec = cur
					needRetry = true
					break waitLoop
				}
			}
			waitCh := s.getCommitWait(rec.ID)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				waitDeadline.Stop()
				return s.jobFromRecordWithChanges(rec, changes), nil, ctx.Err()
			case <-waitDeadline.C:
				timer.Stop()
				break waitLoop
			case <-waitCh:
				timer.Stop()
			case <-timer.C:
				if backoff < 50*time.Millisecond {
					backoff += 10 * time.Millisecond
				}
			}
		}
		waitDeadline.Stop()
		if !needRetry {
			break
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
		if s.onUsage != nil && !isBrowserWorkerLabels(rec.Labels) {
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

func (s *Service) beginCommitWait(jobID string) chan struct{} {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	if s.commitWait == nil {
		s.commitWait = make(map[string]chan struct{})
	}
	ch := make(chan struct{})
	s.commitWait[jobID] = ch
	return ch
}

func (s *Service) endCommitWait(jobID string, ch chan struct{}) {
	s.commitMu.Lock()
	if s.commitWait != nil && s.commitWait[jobID] == ch {
		delete(s.commitWait, jobID)
	}
	s.commitMu.Unlock()
	close(ch)
}

func (s *Service) getCommitWait(jobID string) <-chan struct{} {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	if s.commitWait != nil {
		if ch, ok := s.commitWait[jobID]; ok {
			return ch
		}
	}
	return nil
}
