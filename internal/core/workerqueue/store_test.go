package workerqueue

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

func TestWorkerQueueTokenPollHeartbeatCancelAndLeaseReclaim(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Keep this lease live across SQLite writes even on slow CI disks.
	// Expiry and reclaim tests advance their own clocks explicitly.
	now := time.Now()
	st.now = func() time.Time { return now }
	ctx := context.Background()

	plain, tok, err := st.MintToken(ctx, "hk-runner", []string{"hk", "kvm"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "afw_") {
		t.Fatalf("token %q missing afw_ prefix", plain)
	}
	auth, err := st.AuthenticateToken(ctx, plain)
	if err != nil || auth == nil || auth.ID != tok.ID {
		t.Fatalf("AuthenticateToken failed: %+v err=%v", auth, err)
	}

	_, err = st.Enqueue(ctx, EnqueueRequest{
		ID:      "job-gpu",
		Owner:   "sess-1",
		Command: "echo gpu",
		Labels:  []string{"gpu"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Enqueue(ctx, EnqueueRequest{
		ID:      "job-hk",
		Owner:   "sess-1",
		Command: "echo hk",
		Labels:  []string{"hk"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Worker with [hk kvm] skips gpu job and claims hk job.
	job, err := st.Poll(ctx, PollRequest{
		WorkerID: "w1", Name: "hk-1", Labels: []string{"hk", "kvm"}, Provider: "gvisor", Concurrency: 4,
		LeaseTTL: 50 * time.Millisecond,
	})
	if err != nil || job == nil || job.ID != "job-hk" {
		t.Fatalf("Poll got %+v err=%v", job, err)
	}

	// Cancel propagation on heartbeat.
	cancelled, err := st.Heartbeat(ctx, "job-hk", "w1", "line1\n", "", 50*time.Millisecond)
	if err != nil || cancelled {
		t.Fatalf("expected not cancelled yet, got %v err=%v", cancelled, err)
	}
	ok, err := st.RequestCancel(ctx, "job-hk")
	if err != nil || !ok {
		t.Fatalf("RequestCancel: ok=%v err=%v", ok, err)
	}
	cancelled, err = st.Heartbeat(ctx, "job-hk", "w1", "line2\n", "", 50*time.Millisecond)
	if err != nil || !cancelled {
		t.Fatalf("expected cancel_requested=true, got %v err=%v", cancelled, err)
	}
	if err := st.Complete(ctx, CompleteRequest{JobID: "job-hk", WorkerID: "w1", Status: StatusCancelled, ExitCode: -1}); err != nil {
		t.Fatal(err)
	}

	// Revoked token stops authenticating.
	if err := st.RevokeToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	auth, err = st.AuthenticateToken(ctx, plain)
	if err != nil || auth != nil {
		t.Fatalf("expected revoked token to fail auth, got %+v err=%v", auth, err)
	}
}

func TestWorkerQueueTenantMemoryCeilingAndMetricsRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// Single job exceeding the tenant memory ceiling must be rejected immediately.
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                "j-too-big",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Command:           "echo big",
		MemBytes:          256 << 20,
		MaxTenantMemBytes: 200 << 20,
	}); !errors.Is(err, ErrTenantMemoryCeiling) {
		t.Fatalf("expected ErrTenantMemoryCeiling for oversized single job, got %v", err)
	}

	// Enqueue j1 (128 MiB <= 200 MiB ceiling). Active memory before Poll is 0.
	_, err = st.Enqueue(ctx, EnqueueRequest{
		ID:                "j1",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Project:           "p1",
		Command:           "echo 1",
		MemBytes:          128 << 20,
		MaxTenantMemBytes: 200 << 20,
		Background:        true,
		MaxBandwidthBytes: 4096,
		PIDsLimit:         256,
		TmpLimit:          256 << 20,
		NetPolicyJSON:     `{"default":"deny","allow_hosts":["api.github.com"],"allow_ports":[443]}`,
	})
	if err != nil {
		t.Fatalf("Enqueue j1: %v", err)
	}
	if active, err := st.ActiveMemoryByTenant(ctx, "u1", "user:u1"); err != nil || active != 0 {
		t.Fatalf("ActiveMemoryByTenant while queued = %d err=%v, want 0", active, err)
	}

	// Second job (100 MiB) queues cleanly instead of rejecting, waits behind j1.
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                "j2",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Project:           "p2",
		Command:           "echo 2",
		MemBytes:          100 << 20,
		MaxTenantMemBytes: 200 << 20,
	}); err != nil {
		t.Fatalf("Enqueue j2: %v", err)
	}

	// Worker claims j1; j2 stays queued because 128 + 100 > 200 MiB ceiling.
	claimed, err := st.Poll(ctx, PollRequest{WorkerID: "w1", Concurrency: 2, LeaseTTL: time.Minute})
	if err != nil || claimed == nil || claimed.ID != "j1" {
		t.Fatalf("Poll j1: got %+v err=%v", claimed, err)
	}
	if active, err := st.ActiveMemoryByTenant(ctx, "u1", "user:u1"); err != nil || active != 128<<20 {
		t.Fatalf("ActiveMemoryByTenant while j1 running = %d err=%v, want %d", active, err, 128<<20)
	}
	if next, err := st.Poll(ctx, PollRequest{WorkerID: "w1", Concurrency: 2, LeaseTTL: time.Minute}); err != nil || next != nil {
		t.Fatalf("Poll while j1 running must leave j2 queued, got %+v err=%v", next, err)
	}

	// Completing j1 releases its reservation and lets Poll immediately dispatch j2.
	if err := st.Complete(ctx, CompleteRequest{
		JobID:        "j1",
		WorkerID:     "w1",
		Status:       StatusCompleted,
		CPUMS:        42,
		WallTimeMS:   150,
		PeakMemBytes: 64 << 20,
		OOMKilled:    false,
		IngressBytes: 512,
		EgressBytes:  256,
	}); err != nil {
		t.Fatalf("Complete j1: %v", err)
	}
	if active, err := st.ActiveMemoryByTenant(ctx, "u1", "user:u1"); err != nil || active != 0 {
		t.Fatalf("ActiveMemoryByTenant after complete = %d err=%v, want 0", active, err)
	}
	rec, err := st.Get(ctx, "j1")
	if err != nil || rec == nil {
		t.Fatalf("Get j1: %+v err=%v", rec, err)
	}
	if rec.CPUMS != 42 || rec.WallTimeMS != 150 || rec.PeakMemBytes != 64<<20 ||
		rec.IngressBytes != 512 || rec.EgressBytes != 256 || !rec.Background ||
		rec.MaxBandwidthBytes != 4096 || rec.PIDsLimit != 256 || rec.TmpLimit != 256<<20 ||
		!strings.Contains(rec.NetPolicyJSON, `"api.github.com"`) {
		t.Fatalf("persisted metrics/policy mismatch: %+v", rec)
	}

	// Poll immediately claims j2 once j1 released the slot.
	claimed2, err := st.Poll(ctx, PollRequest{WorkerID: "w1", Concurrency: 2, LeaseTTL: time.Minute})
	if err != nil || claimed2 == nil || claimed2.ID != "j2" {
		t.Fatalf("Poll j2 after release: got %+v err=%v", claimed2, err)
	}
}

func TestWorkerQueueFairnessProjectLockQueueDepthMemAndExpiry(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wq-fair.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// 1. Queue depth cap (MaxTenantQueuedJobs = 2), project serialization, and fair tenant order.
	base := time.Unix(1700000000, 0)
	now := base
	st.now = func() time.Time { return now }

	for i, proj := range []string{"ws1", "ws1"} {
		now = now.Add(time.Millisecond)
		if _, err := st.Enqueue(ctx, EnqueueRequest{
			ID:                      "a" + string(rune('1'+i)),
			Owner:                   "bot|a",
			UserUUID:                "tenant-a",
			Scope:                   "user:tenant-a",
			Project:                 proj,
			Command:                 "echo a",
			MemBytes:                128 << 20,
			MaxTenantMemBytes:       1024 << 20,
			MaxTenantConcurrentJobs: 2,
			MaxTenantQueuedJobs:     2,
		}); err != nil {
			t.Fatalf("Enqueue a%d: %v", i+1, err)
		}
	}
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                  "a3",
		Owner:               "bot|a",
		UserUUID:            "tenant-a",
		Scope:               "user:tenant-a",
		Project:             "ws2",
		Command:             "echo overflow",
		MaxTenantQueuedJobs: 2,
	}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull on 3rd queued job, got %v", err)
	}

	// Tenant B queues later with 256 MiB and tenant A also adds ws2 once space opens after claim.
	now = now.Add(time.Millisecond)
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:        "b1",
		Owner:     "bot|b",
		UserUUID:  "tenant-b",
		Scope:     "user:tenant-b",
		Project:   "ws1",
		Command:   "echo b",
		MemBytes:  256 << 20,
		TimeoutMS: 5000,
	}); err != nil {
		t.Fatalf("Enqueue b1: %v", err)
	}

	// Poll 1: tenant A has a1 oldest -> claims a1.
	c1, err := st.Poll(ctx, PollRequest{WorkerID: "w1", Concurrency: 4, AvailableMemBytes: 512 << 20, LeaseTTL: time.Minute})
	if err != nil || c1 == nil || c1.ID != "a1" {
		t.Fatalf("Poll 1 got %+v err=%v", c1, err)
	}
	// Now tenant A queues a3 on ws2 (256 MiB); A has 1 running (a1) + 1 queued on same project (a2).
	now = now.Add(time.Millisecond)
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                      "a3",
		Owner:                   "bot|a",
		UserUUID:                "tenant-a",
		Scope:                   "user:tenant-a",
		Project:                 "ws2",
		Command:                 "echo a3",
		MemBytes:                128 << 20,
		MaxTenantConcurrentJobs: 2,
		MaxTenantQueuedJobs:     2,
	}); err != nil {
		t.Fatalf("Enqueue a3: %v", err)
	}

	// Worker with only 192 MiB free skips b1 (256 MiB) and a2 (project ws1 busy with a1), picking a3 (128 MiB, ws2).
	c2, err := st.Poll(ctx, PollRequest{WorkerID: "w-small", Concurrency: 1, AvailableMemBytes: 192 << 20, LeaseTTL: time.Minute})
	if err != nil || c2 == nil || c2.ID != "a3" {
		t.Fatalf("Poll small worker got %+v err=%v, want a3", c2, err)
	}

	// Complete a3, then enqueue a4 on ws3 BEFORE polling with big worker:
	// Tenant B has 0 running jobs so b1 MUST win ahead of tenant A's a4 (A already has 1 running: a1).
	if err := st.Complete(ctx, CompleteRequest{JobID: "a3", WorkerID: "w-small", Status: StatusCompleted}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Millisecond)
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                      "a4",
		Owner:                   "bot|a",
		UserUUID:                "tenant-a",
		Scope:                   "user:tenant-a",
		Project:                 "ws3",
		Command:                 "echo a4",
		MemBytes:                128 << 20,
		MaxTenantConcurrentJobs: 2,
		MaxTenantQueuedJobs:     3,
	}); err != nil {
		t.Fatalf("Enqueue a4: %v", err)
	}
	c3, err := st.Poll(ctx, PollRequest{WorkerID: "w-big", Concurrency: 4, AvailableMemBytes: 512 << 20, LeaseTTL: time.Minute})
	if err != nil || c3 == nil || c3.ID != "b1" {
		t.Fatalf("Poll fair tenant got %+v err=%v, want b1 ahead of a4", c3, err)
	}

	// 2. Queue wait expiration.
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:             "expire-me",
		Owner:          "bot|c",
		UserUUID:       "tenant-c",
		Scope:          "user:tenant-c",
		Project:        "ws1",
		Command:        "echo late",
		Labels:         []string{"never-matches"},
		QueueTimeoutMS: 500,
	}); err != nil {
		t.Fatalf("Enqueue expire-me: %v", err)
	}
	now = now.Add(time.Second)
	if _, err := st.Poll(ctx, PollRequest{WorkerID: "w-big", Concurrency: 4, LeaseTTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	expRec, err := st.Get(ctx, "expire-me")
	if err != nil || expRec == nil || expRec.Status != StatusFailed || !strings.Contains(expRec.Error, "timed out waiting") {
		t.Fatalf("expected expired queued job to fail cleanly, got %+v err=%v", expRec, err)
	}
}

func TestOpenMigratesLegacyShellJobsSchema(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	legacyDB, err := storedb.Open(dbPath)
	if err != nil {
		t.Fatalf("storedb.Open: %v", err)
	}
	if err := legacyDB.ExecDDL(ctx, `CREATE TABLE shell_jobs (
		id               TEXT PRIMARY KEY,
		owner            TEXT NOT NULL,
		agent            TEXT NOT NULL DEFAULT '',
		session_key      TEXT NOT NULL DEFAULT '',
		profile          TEXT NOT NULL DEFAULT '',
		environment      TEXT NOT NULL DEFAULT '',
		scope            TEXT NOT NULL DEFAULT '',
		project          TEXT NOT NULL DEFAULT '',
		command          TEXT NOT NULL,
		env_json         TEXT NOT NULL DEFAULT '{}',
		image            TEXT NOT NULL DEFAULT '',
		rootfs           TEXT NOT NULL DEFAULT '',
		labels_json      TEXT NOT NULL DEFAULT '[]',
		manifest_json    TEXT NOT NULL DEFAULT '[]',
		revisions_json   TEXT NOT NULL DEFAULT '{}',
		ignore_json      TEXT NOT NULL DEFAULT '[]',
		work_dir         TEXT NOT NULL DEFAULT '',
		network          TEXT NOT NULL DEFAULT '',
		mem_bytes        BIGINT NOT NULL DEFAULT 0,
		cpu_limit        DOUBLE PRECISION NOT NULL DEFAULT 0,
		timeout_ms       BIGINT NOT NULL DEFAULT 60000,
		output_limit     BIGINT NOT NULL DEFAULT 262144,
		write_back_files INTEGER NOT NULL DEFAULT 10000,
		write_back_bytes BIGINT NOT NULL DEFAULT 1073741824,
		status           TEXT NOT NULL,
		worker_id        TEXT NOT NULL DEFAULT '',
		lease_expires_at BIGINT NOT NULL DEFAULT 0,
		cancel_requested INTEGER NOT NULL DEFAULT 0,
		stdout_tail      TEXT NOT NULL DEFAULT '',
		stderr_tail      TEXT NOT NULL DEFAULT '',
		exit_code        INTEGER NOT NULL DEFAULT 0,
		timed_out        INTEGER NOT NULL DEFAULT 0,
		truncated        INTEGER NOT NULL DEFAULT 0,
		err_msg          TEXT NOT NULL DEFAULT '',
		added_json       TEXT NOT NULL DEFAULT '[]',
		deleted_json     TEXT NOT NULL DEFAULT '[]',
		cpu_ms           BIGINT NOT NULL DEFAULT 0,
		created_at       BIGINT NOT NULL,
		started_at       BIGINT NOT NULL DEFAULT 0,
		finished_at      BIGINT NOT NULL DEFAULT 0,
		committed        INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("create legacy shell_jobs: %v", err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("workerqueue.Open on legacy schema: %v", err)
	}
	defer st.Close()

	for _, col := range []string{"tenant_key", "packages_json"} {
		has, err := st.db.HasColumn(ctx, "shell_jobs", col)
		if err != nil || !has {
			t.Fatalf("HasColumn(%q) = %v, err=%v", col, has, err)
		}
	}

	jobID, err := st.Enqueue(ctx, EnqueueRequest{
		ID:       "legacy-migrated-job",
		Owner:    "bot|legacy",
		UserUUID: "u_legacy",
		Command:  "echo migrated",
		Packages: []string{"jq"},
	})
	if err != nil {
		t.Fatalf("Enqueue after migration: %v", err)
	}
	if jobID != "legacy-migrated-job" {
		t.Fatalf("unexpected Enqueue id: %q", jobID)
	}
}

func TestScopedWorkerLabelsCannotClaimUnlabeledOrOtherTenantJobs(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wq-scoped.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// Unlabeled job, generic unkernel job, and other-tenant job must all be skipped.
	for _, tc := range []struct {
		id     string
		labels []string
	}{
		{id: "j-unlabeled", labels: nil},
		{id: "j-generic", labels: []string{"unkernel"}},
		{id: "j-other", labels: []string{"unkernel", "browser:demo-b"}},
		{id: "j-match", labels: []string{"unkernel", "browser:demo-a"}},
	} {
		if _, err := st.Enqueue(ctx, EnqueueRequest{
			ID:      tc.id,
			Owner:   "bot|c1",
			Command: "uname -a",
			Labels:  tc.labels,
		}); err != nil {
			t.Fatalf("Enqueue %s: %v", tc.id, err)
		}
	}

	claimed, err := st.Poll(ctx, PollRequest{
		WorkerID:    "bw-a",
		Labels:      []string{"unkernel", "browser:demo-a"},
		Concurrency: 1,
		LeaseTTL:    time.Minute,
	})
	if err != nil || claimed == nil || claimed.ID != "j-match" {
		t.Fatalf("first scoped poll got %+v err=%v, want j-match", claimed, err)
	}

	// Subsequent poll by demo-a must NOT claim unlabeled, generic, or demo-b jobs.
	next, err := st.Poll(ctx, PollRequest{
		WorkerID:    "bw-a",
		Labels:      []string{"unkernel", "browser:demo-a"},
		Concurrency: 1,
		LeaseTTL:    time.Minute,
	})
	if err != nil || next != nil {
		t.Fatalf("second scoped poll must return nil, got %+v err=%v", next, err)
	}
}

func TestSweepStaleWorkersAndRevokedTokens(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wq-sweep.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	now := time.Unix(1700000000, 0)
	st.now = func() time.Time { return now }

	// Register two workers at t=0: one idle, one holding a running job with a 20m lease.
	if _, err := st.Poll(ctx, PollRequest{WorkerID: "w-stale-idle", Name: "idle", Concurrency: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enqueue(ctx, EnqueueRequest{ID: "j-busy", Owner: "bot|1", Command: "sleep 60"}); err != nil {
		t.Fatal(err)
	}
	claimed, err := st.Poll(ctx, PollRequest{WorkerID: "w-stale-busy", Name: "busy", Concurrency: 1, LeaseTTL: 20 * time.Minute})
	if err != nil || claimed == nil || claimed.ID != "j-busy" {
		t.Fatalf("Poll w-stale-busy got %+v err=%v", claimed, err)
	}

	// Mint 3 tokens at t=0: active, revoked-old, and revoked-recent.
	plainActive, tokActive, err := st.MintToken(ctx, "active", nil)
	if err != nil {
		t.Fatal(err)
	}
	plainRevokedOld, tokRevokedOld, err := st.MintToken(ctx, "revoked-old", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, tokRevokedRecent, err := st.MintToken(ctx, "revoked-recent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeToken(ctx, tokRevokedOld.ID); err != nil {
		t.Fatal(err)
	}

	// Advance 5m: heartbeat with bogus workerID must not update w-stale-idle's last_seen.
	now = now.Add(5 * time.Minute)
	if _, err := st.Heartbeat(ctx, "j-busy", "w-stale-idle", "", "", 20*time.Minute); err == nil {
		t.Fatal("accepted heartbeat from a different worker")
	}

	// Advance to t=10m: revoke tok-revoked-recent, register w-fresh, and verify
	// a valid Heartbeat on j-busy refreshes w-stale-busy's last_seen.
	now = now.Add(5 * time.Minute)
	if err := st.RevokeToken(ctx, tokRevokedRecent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Poll(ctx, PollRequest{WorkerID: "w-fresh", Name: "fresh", Concurrency: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Heartbeat(ctx, "j-busy", "w-stale-busy", "ok\n", "", 20*time.Minute); err != nil {
		t.Fatal(err)
	}

	// Verify w-stale-busy's last_seen was bumped to t=10m, while w-stale-idle stayed at t=0.
	workers, err := st.ListWorkers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lastSeen := map[string]int64{}
	for _, w := range workers {
		lastSeen[w.ID] = w.LastSeen
	}
	if lastSeen["w-stale-idle"] != 1700000000 {
		t.Fatalf("w-stale-idle last_seen = %d, want 1700000000", lastSeen["w-stale-idle"])
	}
	if lastSeen["w-stale-busy"] != now.Unix() {
		t.Fatalf("w-stale-busy last_seen = %d, want %d after valid heartbeat", lastSeen["w-stale-busy"], now.Unix())
	}

	// Advance to t=16m (cutoff = t=1m): w-stale-idle (t=0) is swept, while w-fresh and w-stale-busy remain.
	now = now.Add(6 * time.Minute)
	cutoff := now.Add(-15 * time.Minute)
	sweptWorkers, err := st.SweepStaleWorkers(ctx, cutoff)
	if err != nil {
		t.Fatalf("SweepStaleWorkers: %v", err)
	}
	if sweptWorkers != 1 {
		t.Fatalf("SweepStaleWorkers = %d, want 1", sweptWorkers)
	}
	workers, err = st.ListWorkers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(workers) != 2 {
		t.Fatalf("remaining workers = %+v, want 2", workers)
	}
	for _, w := range workers {
		if w.ID == "w-stale-idle" {
			t.Fatalf("w-stale-idle should have been swept")
		}
	}

	// Advance to t=26m (cutoff = t=11m): keep w-fresh alive via Poll.
	// w-stale-busy's last_seen (t=10m) is now < cutoff,
	// but its job lease (t=10m + 20m = t=30m) is still active, so it must NOT be swept.
	now = now.Add(10 * time.Minute)
	if _, err := st.Poll(ctx, PollRequest{WorkerID: "w-fresh", Name: "fresh", Concurrency: 2}); err != nil {
		t.Fatal(err)
	}
	sweptWorkers, err = st.SweepStaleWorkers(ctx, now.Add(-15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if sweptWorkers != 0 {
		t.Fatalf("SweepStaleWorkers while lease active = %d, want 0", sweptWorkers)
	}

	// Advance to t=31m (past job lease_expires_at = t=30m) without polling: w-stale-busy is now swept.
	now = now.Add(5 * time.Minute)
	sweptWorkers, err = st.SweepStaleWorkers(ctx, now.Add(-15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if sweptWorkers != 1 {
		t.Fatalf("SweepStaleWorkers after lease expiry = %d, want 1", sweptWorkers)
	}

	// A swept worker can re-register cleanly via Poll.
	if _, err := st.Poll(ctx, PollRequest{WorkerID: "w-stale-idle", Name: "idle-restarted", Concurrency: 1}); err != nil {
		t.Fatalf("re-register swept worker: %v", err)
	}

	// Sweep revoked tokens older than 15m at t=16m (cutoff = t=1m): only tokRevokedOld (revoked at t=0) is deleted.
	sweptTokens, err := st.SweepRevokedTokens(ctx, time.Unix(1700000000, 0).Add(time.Minute))
	if err != nil {
		t.Fatalf("SweepRevokedTokens: %v", err)
	}
	if sweptTokens != 1 {
		t.Fatalf("SweepRevokedTokens = %d, want 1", sweptTokens)
	}
	tokens, err := st.ListTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 {
		t.Fatalf("remaining tokens = %+v, want 2", tokens)
	}
	for _, tok := range tokens {
		if tok.ID == tokRevokedOld.ID {
			t.Fatalf("tokRevokedOld should have been swept")
		}
	}
	// Authentication remains allowlist-based: deleted revoked token still fails, active token still works.
	if auth, err := st.AuthenticateToken(ctx, plainRevokedOld); err != nil || auth != nil {
		t.Fatalf("swept revoked token must not authenticate: %+v err=%v", auth, err)
	}
	if auth, err := st.AuthenticateToken(ctx, plainActive); err != nil || auth == nil || auth.ID != tokActive.ID {
		t.Fatalf("active token failed auth after sweep: %+v err=%v", auth, err)
	}
}

func TestClaimFencingAndUploadOwnership(t *testing.T) {
	ctx := t.Context()
	st, err := Open(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	st.now = func() time.Time { return now }
	id, err := st.Enqueue(ctx, EnqueueRequest{QueueTimeoutMS: 5})
	if err != nil {
		t.Fatal(err)
	}
	poll := func() *JobRecord {
		rec, err := st.Poll(ctx, PollRequest{WorkerID: "worker", TokenID: "token", LeaseTTL: time.Second})
		if err != nil || rec == nil || rec.LeaseToken == "" {
			t.Fatalf("claim failed: %v", err)
		}
		return rec
	}
	first := poll()
	if _, err := st.HeartbeatClaim(ctx, id, "worker", "other", first.LeaseToken, "", "", time.Second); err == nil {
		t.Fatal("wrong token")
	}
	now = now.Add(2 * time.Second)
	second := poll()
	req := CompleteRequest{JobID: id, TokenID: "token", WorkerID: "worker", LeaseToken: first.LeaseToken}
	if st.Complete(ctx, req) == nil {
		t.Fatal("stale lease accepted")
	}
	req.LeaseToken = second.LeaseToken
	req.WorkerID = ""
	if st.Complete(ctx, req) == nil {
		t.Fatal("empty worker id accepted")
	}
	req.WorkerID = "worker"
	req.Added = []AddedEntry{{Path: "output", Handle: "media:" + strings.Repeat("a", 64), Size: 4}}
	if st.Complete(ctx, req) == nil {
		t.Fatal("unverified handle accepted")
	}
	if err := st.RecordUpload(ctx, second.LeaseToken, req.Added[0].Handle, 4); err != nil {
		t.Fatal(err)
	}
	if err := st.Complete(ctx, req); err != nil {
		t.Fatal(err)
	}
}
func TestConcurrentPollAdmission(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "q.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for range 3 {
		if _, err := a.Enqueue(ctx, EnqueueRequest{TenantKey: "alice", MaxTenantConcurrentJobs: 1}); err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan *JobRecord, 2)
	start := make(chan struct{})
	for id, q := range map[string]*Store{"one": a, "two": b} {
		go func() {
			<-start
			rec, err := q.Poll(ctx, PollRequest{WorkerID: id})
			if err != nil {
				t.Error(err)
			}
			results <- rec
		}()
	}
	close(start)
	if (<-results == nil) == (<-results == nil) {
		t.Fatal("expected exactly one admitted job")
	}
}

func TestBackgroundDeadlineWithoutPoll(t *testing.T) {
	ctx := t.Context()
	st, err := Open(filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	st.now = func() time.Time { return now }
	id, err := st.Enqueue(ctx, EnqueueRequest{Background: true, QueueTimeoutMS: 10})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	ids, err := st.PendingBackground(ctx)
	if err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatalf("pending %v: %v", ids, err)
	}
	if ok, err := st.MarkCommitted(ctx, id); !ok || err != nil {
		t.Fatal(err)
	}
	if ids, err = st.PendingBackground(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("pending %v: %v", ids, err)
	}
}

func TestTokenTTLAndUsageUpperBoundClamping(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "ttl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Unix(1700000000, 0)
	st.now = func() time.Time { return now }

	plain, info, err := st.MintTokenWithTTL(ctx, "short", nil, 60*time.Second)
	if err != nil || info.ExpiresAt != now.Unix()+60 {
		t.Fatalf("MintTokenWithTTL = %+v err=%v", info, err)
	}
	if auth, err := st.AuthenticateToken(ctx, plain); err != nil || auth == nil {
		t.Fatalf("expected valid token before expiry, got %+v err=%v", auth, err)
	}
	now = now.Add(61 * time.Second)
	if auth, err := st.AuthenticateToken(ctx, plain); err != nil || auth != nil {
		t.Fatalf("expected expired token to fail auth, got %+v err=%v", auth, err)
	}

	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID: "j-clamp", Command: "echo", TimeoutMS: 10_000, CPULimit: 1, MemBytes: 64 << 20, MaxBandwidthBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	rec, err := st.Poll(ctx, PollRequest{WorkerID: "w1", TokenID: "t1", LeaseTTL: time.Minute})
	if err != nil || rec == nil {
		t.Fatalf("poll: %v", err)
	}
	if err := st.Complete(ctx, CompleteRequest{
		JobID: "j-clamp", WorkerID: "w1", TokenID: "t1", LeaseToken: rec.LeaseToken,
		CPUMS: 1 << 50, WallTimeMS: 1 << 50, PeakMemBytes: 1 << 50, IngressBytes: 1 << 50, EgressBytes: 1 << 50,
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := st.Get(ctx, "j-clamp")
	if got.WallTimeMS > 70_000 || got.CPUMS > 140_000 || got.PeakMemBytes > (64<<20)+(256<<20) {
		t.Fatalf("usage was not clamped: %+v", got)
	}
}

func TestIdlePollDoesNotLockAdmission(t *testing.T) {
	ctx := t.Context()
	q, err := Open(filepath.Join(t.TempDir(), "queue.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	// Treat every admission update as an error, including no-op writes.
	if _, err = q.Enqueue(ctx, EnqueueRequest{Labels: []string{"browser:a"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = q.db.Exec(ctx, `CREATE TRIGGER forbid_admission BEFORE UPDATE ON worker_admission BEGIN SELECT RAISE(FAIL,'admission touched'); END`); err != nil {
		t.Fatal(err)
	}
	_, token, err := q.MintToken(ctx, "b", []string{"browser:b"})
	if err != nil {
		t.Fatal(err)
	}
	req := PollRequest{WorkerID: "b", TokenID: token.ID, Labels: token.Labels}
	if job, err := q.Poll(ctx, req); err != nil || job != nil {
		t.Fatalf("idle poll: %+v %v", job, err)
	}
	req.TokenID = "other"
	if _, err := q.Poll(ctx, req); !errors.Is(err, ErrWorkerIDOwned) {
		t.Fatalf("idle worker takeover: %v", err)
	}
	if _, err := q.Poll(ctx, PollRequest{WorkerID: "a", Labels: []string{"browser:a"}}); err == nil || !strings.Contains(err.Error(), "admission touched") {
		t.Fatalf("claim skipped lock: %v", err)
	}
}

func TestBlockedPollDoesNotLockAdmission(t *testing.T) {
	ctx := t.Context()
	q, err := Open(filepath.Join(t.TempDir(), "queue.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	for i, job := range []EnqueueRequest{
		{TenantKey: "one", Scope: "shared", Project: "busy"},
		{TenantKey: "one", Scope: "other", Project: "free", MaxTenantConcurrentJobs: 1},
		{TenantKey: "two", Scope: "shared", Project: "busy"},
	} {
		if _, err = q.Enqueue(ctx, job); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if j, err := q.Poll(ctx, PollRequest{WorkerID: "running"}); err != nil || j == nil {
				t.Fatalf("first claim: %v %v", j, err)
			}
		}
	}
	if _, err = q.db.Exec(ctx, `CREATE TRIGGER forbid_admission BEFORE UPDATE ON worker_admission BEGIN SELECT RAISE(FAIL,'admission touched'); END`); err != nil {
		t.Fatal(err)
	}
	if j, err := q.Poll(ctx, PollRequest{WorkerID: "waiting"}); err != nil || j != nil {
		t.Fatalf("blocked queue: %v %v", j, err)
	}
}
