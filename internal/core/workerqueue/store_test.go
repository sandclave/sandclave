package workerqueue

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkerQueueTokenPollHeartbeatCancelAndLeaseReclaim(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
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

	_, err = st.Enqueue(ctx, EnqueueRequest{
		ID:                "j1",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Command:           "echo 1",
		MemBytes:          128 << 20,
		MaxTenantMemBytes: 200 << 20,
		Background:        true,
		MaxBandwidthBytes: 4096,
	})
	if err != nil {
		t.Fatalf("Enqueue j1: %v", err)
	}
	if active, err := st.ActiveMemoryByTenant(ctx, "u1", "user:u1"); err != nil || active != 128<<20 {
		t.Fatalf("ActiveMemoryByTenant = %d err=%v, want %d", active, err, 128<<20)
	}

	// Second concurrent job exceeding 200 MiB ceiling must be rejected.
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                "j2",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Command:           "echo 2",
		MemBytes:          100 << 20,
		MaxTenantMemBytes: 200 << 20,
	}); !errors.Is(err, ErrTenantMemoryCeiling) {
		t.Fatalf("expected ErrTenantMemoryCeiling, got %v", err)
	}

	// Worker claims j1, then completing j1 releases its reservation and persists physical metrics.
	claimed, err := st.Poll(ctx, PollRequest{WorkerID: "w1", Concurrency: 1, LeaseTTL: time.Minute})
	if err != nil || claimed == nil || claimed.ID != "j1" {
		t.Fatalf("Poll j1: got %+v err=%v", claimed, err)
	}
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
		rec.IngressBytes != 512 || rec.EgressBytes != 256 || !rec.Background || rec.MaxBandwidthBytes != 4096 {
		t.Fatalf("persisted metrics mismatch: %+v", rec)
	}

	// Enqueueing j2 succeeds once j1 released the reservation.
	if _, err := st.Enqueue(ctx, EnqueueRequest{
		ID:                "j2",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Command:           "echo 2",
		MemBytes:          100 << 20,
		MaxTenantMemBytes: 200 << 20,
	}); err != nil {
		t.Fatalf("Enqueue j2 after release: %v", err)
	}
}
