package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/caps"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shelljobs"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/core/tools"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/drivers/shell"
	"github.com/sandclave/sandclave/internal/worker"
	"github.com/sandclave/sandclave/internal/worker/netstack"
)

type sandboxWiringDeps struct {
	ctx         context.Context
	cfg         *config.Config
	rtStore     runtime.Store
	leaseOwner  string
	filesMgr    *files.Manager
	mediaSvc    *media.Service
	shellMgr    *shell.Manager
	toolReg     *tools.Registry
	cellsStore  *cells.Store
	identReg    *identity.Registry
	netPolicy   netguard.Policy
	usageWriter caps.UsageRecorder
	usageEvents bool
	log         *slog.Logger
}

type sandboxWiring struct {
	shellJobs   *shelljobs.Service
	workerQueue *workerqueue.Store
	shellFront  *shellops.Front
	jobDelivery *atomic.Pointer[caps.JobDeliverer]
	deliverJob  func(owner string, msg session.Message)
}

func openSandboxWiring(d sandboxWiringDeps) (*sandboxWiring, error) {
	envSpecs := make(map[string]sandbox.EnvSpec, len(d.cfg.Environments))
	for name, e := range d.cfg.Environments {
		envSpecs[name] = sandbox.EnvSpec{Image: e.Image, Rootfs: e.Rootfs, Env: e.Env}
	}
	sbx := d.cfg.Runtime.Sandbox
	sandboxDir := d.cfg.SandboxDataDir()
	sandboxRunner, sandboxInspector := newSandboxRunner(sbx, sandboxDir, d.log)
	sandboxEnvs := sandbox.NewEnvs(sandboxDir, envSpecs, d.log)
	if sbx.ProviderName() == "microsandbox" {
		sandboxEnvs.SetNativeImages(true)
	}
	shellJobs := shelljobs.New(shelljobs.Config{
		Concurrency:          sbx.Concurrency,
		PerScope:             sbx.PerUser,
		QueueTimeout:         sbx.QueueWait(),
		Timeout:              sbx.JobTimeout(),
		MaxTimeout:           sbx.JobMaxTimeout(),
		BackgroundMaxTimeout: sbx.BackgroundTimeout(),
		Limits: sandbox.Limits{
			OutputBytes: sbx.OutputBytes(),
			TmpBytes:    sbx.TmpBytes(),
			MemoryBytes: sbx.MemoryBytes(),
			CPUs:        sbx.CPUs,
			PIDs:        sbx.PIDs,
		},
		WriteBack: workspace.Limits{MaxFiles: sbx.WriteBackFiles(), MaxBytes: sbx.WriteBackBytes()},
		Remote:    sbx.ProviderName() == "remote",
	}, sandboxRunner, sandboxEnvs,
		workspace.New(filepath.Join(sandboxDir, "workspaces"), d.filesMgr, d.log), d.filesMgr, d.log)
	shellJobs.SetStore(d.ctx, d.rtStore, d.leaseOwner)
	workerQueue, err := workerqueue.Open(d.cfg.ClusterStore())
	if err != nil {
		return nil, err
	}
	shellJobs.SetWorkerQueue(workerQueue)
	shellJobs.SetMedia(d.mediaSvc)
	shellFront := &shellops.Front{SSH: d.shellMgr, Jobs: shellJobs, Files: d.filesMgr}
	var jobDelivery atomic.Pointer[caps.JobDeliverer]
	deliverJob := func(owner string, msg session.Message) {
		if fn := jobDelivery.Load(); fn != nil {
			(*fn)(owner, msg)
		}
	}
	shellJobs.SetTenantPolicy(func(pctx context.Context, userUUID, scope string) (shelljobs.TenantPolicy, error) {
		return resolveTenantSandboxPolicy(pctx, d, userUUID, scope), nil
	})
	shellJobs.SetNetFactory(func(maxTotalBytes int64) (shelljobs.LocalNetHandle, error) {
		jn, err := worker.NewJobNetwork(netstack.Policy{
			NetGuard:      d.netPolicy,
			MaxTotalBytes: maxTotalBytes,
		}, d.log)
		if err != nil {
			return nil, err
		}
		return localJobNetAdapter{h: jn}, nil
	})
	shellJobs.SetUsageRecorder(func(u shelljobs.JobUsage) {
		if d.usageWriter == nil {
			return
		}
		prefix, kind := "sandbox:", "sandbox"
		if u.Provider == "remote" {
			prefix, kind = "worker:", "worker"
		}
		_ = d.usageWriter.RecordUsage(runtime.UsageRecord{
			UserID:              u.TenantID,
			Agent:               u.Agent,
			Model:               prefix + u.Environment,
			Kind:                kind,
			CPUTimeMS:           u.CPUTimeMS,
			WorkerCPUMS:         u.CPUTimeMS,
			WallTimeMS:          u.WallTimeMS,
			MemoryMBMS:          u.MemoryMBMS,
			SandboxIngressBytes: u.IngressBytes,
			SandboxEgressBytes:  u.EgressBytes,
			CostMicroUSD:        d.cfg.Pricing.EstimateWorkerCostMicroUSD(u.CPUTimeMS),
			OK:                  u.OK,
		}, d.usageEvents)
	})
	shellJobs.SetRemoteDone(func(rec *workerqueue.JobRecord, job shelljobs.Job) {
		var uPtr, mPtr *string
		if rec.UserUUID != "" {
			u := rec.UserUUID
			uPtr = &u
		}
		if rec.MembershipUUID != "" {
			m := rec.MembershipUUID
			mPtr = &m
		}
		deliverJob(rec.Owner, session.Message{
			ID:      "shell:" + job.ID,
			Type:    "shell.result",
			From:    "system:shell",
			Ts:      time.Now().Unix(),
			Payload: shellops.JobMap(job),
			Provenance: &session.Provenance{
				Kind:           "shell",
				Principal:      "session:" + rec.Owner,
				UserUUID:       uPtr,
				MembershipUUID: mPtr,
			},
		})
	})
	if sandboxInUse(d.cfg) {
		if err := shellJobs.Available(); err != nil {
			d.log.Warn("an agent has a sandbox shell profile, but shell jobs cannot run on this instance", "err", err)
		} else if enforced, note := sandboxInspector.Limiting(); !enforced {
			d.log.Warn("shell jobs will run without memory and CPU limits", "why", strings.TrimPrefix(note, "memory and CPU limits are not enforced: "))
		}
	}
	tools.RegisterShellBuiltins(d.toolReg, shellFront)
	tools.RegisterSSHBuiltins(d.toolReg, shellFront)
	return &sandboxWiring{
		shellJobs:   shellJobs,
		workerQueue: workerQueue,
		shellFront:  shellFront,
		jobDelivery: &jobDelivery,
		deliverJob:  deliverJob,
	}, nil
}

func resolveTenantSandboxPolicy(pctx context.Context, d sandboxWiringDeps, userUUID, scope string) shelljobs.TenantPolicy {
	sbx := d.cfg.Runtime.Sandbox
	tid := strings.TrimSpace(userUUID)
	if tid == "" {
		tid = files.TenantFromScope(scope)
	}
	pol := shelljobs.TenantPolicy{
		TenantID:               tid,
		MaxMemoryBytes:         sbx.TenantMemoryBytes(),
		MaxTaskMemoryBytes:     sbx.MaxTaskMemoryBytes(),
		DailyBandwidthBytesCap: sbx.DailyBandwidthBytes(),
		DailyCPUTimeMSCap:      sbx.DailyCPUTimeMS,
		DailyMemoryMBMinCap:    int64(sbx.DailyMemoryMBMin),
	}
	if cid, ok := strings.CutPrefix(tid, "cell:"); ok {
		applyCellConfigSandboxPolicy(&pol, d.cfg.Runtime.Cells)
		if d.cellsStore != nil {
			if cell, err := d.cellsStore.GetCell(pctx, cid); err == nil {
				applyCellSandboxPolicy(&pol, cell)
			}
		}
	} else if tid != "" && d.identReg != nil {
		if prof, ok, err := d.identReg.Get(tid); err == nil && ok {
			if prof.MaxMemoryBytes > 0 {
				pol.MaxMemoryBytes = prof.MaxMemoryBytes
			}
			if prof.MaxTaskMemoryBytes > 0 {
				pol.MaxTaskMemoryBytes = prof.MaxTaskMemoryBytes
			}
			if prof.DailyBandwidthBytesCap > 0 {
				pol.DailyBandwidthBytesCap = prof.DailyBandwidthBytesCap
			}
			if prof.DailyCPUTimeMSCap > 0 {
				pol.DailyCPUTimeMSCap = prof.DailyCPUTimeMSCap
			}
			if prof.DailyMemoryMBMinCap > 0 {
				pol.DailyMemoryMBMinCap = prof.DailyMemoryMBMinCap
			}
		}
	}
	if tid != "" && d.rtStore != nil {
		if tot, err := d.rtStore.UsageForDay(tid, runtime.DayKey(time.Now())); err == nil {
			pol.UsedBandwidthBytes = tot.SandboxIngressBytes + tot.SandboxEgressBytes
			pol.UsedCPUTimeMS = tot.CPUTimeMS
			pol.UsedMemoryMBMS = tot.MemoryMBMS
		}
	}
	return pol
}

func applyCellConfigSandboxPolicy(pol *shelljobs.TenantPolicy, cc config.CellsConfig) {
	if v := cc.MaxMemoryBytes(); v > 0 {
		pol.MaxMemoryBytes = v
	}
	if v := cc.MaxTaskMemoryBytes(); v > 0 {
		pol.MaxTaskMemoryBytes = v
	}
	if v := cc.DailyBandwidthBytes(); v > 0 {
		pol.DailyBandwidthBytesCap = v
	}
	if cc.DefaultDailyCPUTimeMS > 0 {
		pol.DailyCPUTimeMSCap = cc.DefaultDailyCPUTimeMS
	}
	if cc.DefaultDailyMemoryMBMin > 0 {
		pol.DailyMemoryMBMinCap = int64(cc.DefaultDailyMemoryMBMin)
	}
	if cc.DefaultMaxJobTimeoutS > 0 {
		pol.MaxJobTimeout = time.Duration(cc.DefaultMaxJobTimeoutS) * time.Second
	}
	if cc.DefaultMaxBgJobTimeoutS > 0 {
		pol.MaxBgJobTimeout = time.Duration(cc.DefaultMaxBgJobTimeoutS) * time.Second
	}
	if cc.DefaultSyncQueueWaitS > 0 {
		pol.SyncQueueWait = time.Duration(cc.DefaultSyncQueueWaitS) * time.Second
	}
	if cc.DefaultBgQueueWaitS > 0 {
		pol.BgQueueWait = time.Duration(cc.DefaultBgQueueWaitS) * time.Second
	}
	if cc.DefaultMaxConcurrentJob > 0 {
		pol.MaxConcurrentJobs = cc.DefaultMaxConcurrentJob
	}
	if cc.DefaultMaxQueuedJobs > 0 {
		pol.MaxQueuedJobs = cc.DefaultMaxQueuedJobs
	}
	if cc.DefaultMaxJobCPUs > 0 {
		pol.MaxJobCPUs = cc.DefaultMaxJobCPUs
	}
	if cc.DefaultMaxJobPIDs > 0 {
		pol.MaxJobPIDs = cc.DefaultMaxJobPIDs
	}
	if v := cc.MaxJobTmpBytes(); v > 0 {
		pol.MaxJobTmpBytes = v
	}
	if v := cc.MaxJobOutputBytes(); v > 0 {
		pol.MaxJobOutputBytes = v
	}
	if cc.DefaultWriteBackFiles > 0 {
		pol.MaxWriteBackFiles = cc.DefaultWriteBackFiles
	}
	if v := cc.MaxWriteBackBytes(); v > 0 {
		pol.MaxWriteBackBytes = v
	}
}

func applyCellSandboxPolicy(pol *shelljobs.TenantPolicy, cell cells.Cell) {
	if cell.MaxMemoryBytes > 0 {
		pol.MaxMemoryBytes = cell.MaxMemoryBytes
	}
	if cell.MaxTaskMemoryBytes > 0 {
		pol.MaxTaskMemoryBytes = cell.MaxTaskMemoryBytes
	}
	if cell.DailyBandwidthBytesCap > 0 {
		pol.DailyBandwidthBytesCap = cell.DailyBandwidthBytesCap
	}
	if cell.DailyCPUTimeMSCap > 0 {
		pol.DailyCPUTimeMSCap = cell.DailyCPUTimeMSCap
	}
	if cell.DailyMemoryMBMinCap > 0 {
		pol.DailyMemoryMBMinCap = cell.DailyMemoryMBMinCap
	}
	if cell.MaxJobTimeoutS > 0 {
		pol.MaxJobTimeout = time.Duration(cell.MaxJobTimeoutS) * time.Second
	}
	if cell.MaxBgJobTimeoutS > 0 {
		pol.MaxBgJobTimeout = time.Duration(cell.MaxBgJobTimeoutS) * time.Second
	}
	if cell.SyncQueueWaitS > 0 {
		pol.SyncQueueWait = time.Duration(cell.SyncQueueWaitS) * time.Second
	}
	if cell.BgQueueWaitS > 0 {
		pol.BgQueueWait = time.Duration(cell.BgQueueWaitS) * time.Second
	}
	if cell.MaxConcurrentJobs > 0 {
		pol.MaxConcurrentJobs = cell.MaxConcurrentJobs
	}
	if cell.MaxQueuedJobs > 0 {
		pol.MaxQueuedJobs = cell.MaxQueuedJobs
	}
	if cell.MaxJobCPUs > 0 {
		pol.MaxJobCPUs = cell.MaxJobCPUs
	}
	if cell.MaxJobPIDs > 0 {
		pol.MaxJobPIDs = cell.MaxJobPIDs
	}
	if cell.MaxJobTmpBytes > 0 {
		pol.MaxJobTmpBytes = cell.MaxJobTmpBytes
	}
	if cell.MaxJobOutputBytes > 0 {
		pol.MaxJobOutputBytes = cell.MaxJobOutputBytes
	}
	if cell.MaxWriteBackFiles > 0 {
		pol.MaxWriteBackFiles = cell.MaxWriteBackFiles
	}
	if cell.MaxWriteBackBytes > 0 {
		pol.MaxWriteBackBytes = cell.MaxWriteBackBytes
	}
}
