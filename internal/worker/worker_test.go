package worker

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/worker/netstack"
	"github.com/sandclave/sandclave/internal/workerapi"
)

func TestEffectiveJobMemoryAndMinPositive(t *testing.T) {
	cases := []struct {
		name      string
		jobMem    int64
		workerMax int64
		want      int64
	}{
		{"clamped to worker max", 256 << 20, 128 << 20, 128 << 20},
		{"unset job inherits worker max", 0, 128 << 20, 128 << 20},
		{"below worker max preserved", 64 << 20, 128 << 20, 64 << 20},
		{"unlimited worker preserves job", 256 << 20, 0, 256 << 20},
	}
	for _, tc := range cases {
		if got := effectiveJobMemory(tc.jobMem, tc.workerMax); got != tc.want {
			t.Errorf("%s: effectiveJobMemory(%d, %d) = %d, want %d", tc.name, tc.jobMem, tc.workerMax, got, tc.want)
		}
	}

	if got := minPositiveInt64(0, 500); got != 500 {
		t.Errorf("minPositiveInt64(0, 500) = %d, want 500", got)
	}
	if got := minPositiveInt64(500, 0); got != 500 {
		t.Errorf("minPositiveInt64(500, 0) = %d, want 500", got)
	}
	if got := minPositiveInt64(300, 500); got != 300 {
		t.Errorf("minPositiveInt64(300, 500) = %d, want 300", got)
	}
	if got := minPositiveInt64(500, 300); got != 300 {
		t.Errorf("minPositiveInt64(500, 300) = %d, want 300", got)
	}
}

type stubNetHandle struct {
	stats netstack.Stats
}

func (s *stubNetHandle) NetNSPath() string     { return "" }
func (s *stubNetHandle) ResolvConf() string    { return "" }
func (s *stubNetHandle) Stats() netstack.Stats { return s.stats }
func (s *stubNetHandle) Close() error          { return nil }

func TestWorkerExecuteJobPropagatesMetricsAndClamps(t *testing.T) {
	dir := t.TempDir()
	wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()

	blobs, err := media.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	h, err := workerapi.New(workerapi.Config{Queue: wq, Blobs: blobs})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	plain, _, err := wq.MintToken(context.Background(), "w1", []string{"hk"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	jobID, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{
		ID:                "wj-metrics",
		Owner:             "bot|s1",
		UserUUID:          "u1",
		Scope:             "user:u1",
		Command:           "echo ok",
		Labels:            []string{"hk"},
		Network:           "public",
		MemBytes:          512 << 20,
		MaxBandwidthBytes: 4096,
		TimeoutMS:         5000,
	})
	if err != nil {
		t.Fatal(err)
	}

	var gotMemBytes int64
	var gotNetPolicy netstack.Policy
	ag, err := New(Config{
		WorkerID:          "w1",
		ServerURL:         srv.URL,
		Token:             plain,
		Labels:            []string{"hk"},
		MaxJobMemoryBytes: 128 << 20,
		CacheDir:          filepath.Join(dir, "cache"),
		PollInterval:      20 * time.Millisecond,
		HeartbeatInterval: time.Second,
		NetPolicy:         netstack.Policy{MaxTotalBytes: 8192},
		NetFactory: func(policy netstack.Policy, _ *slog.Logger) (JobNetworkHandle, error) {
			gotNetPolicy = policy
			return &stubNetHandle{stats: netstack.Stats{IngressBytes: 1234, EgressBytes: 567}}, nil
		},
		Runner: func(_ context.Context, req ExecRequest) (*sandbox.Result, error) {
			gotMemBytes = req.Job.MemBytes
			return &sandbox.Result{
				ExitCode:        0,
				CPUTime:         37 * time.Millisecond,
				Duration:        250 * time.Millisecond,
				PeakMemoryBytes: 32 << 20,
				OOMKilled:       false,
			}, nil
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancelRun := context.WithTimeout(ctx, 5*time.Second)
	defer cancelRun()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ag.Run(runCtx)
	}()

	deadline := time.Now().Add(4 * time.Second)
	var rec *workerqueue.JobRecord
	for time.Now().Before(deadline) {
		rec, err = wq.Get(ctx, jobID)
		if err == nil && rec != nil && rec.Status == workerqueue.StatusCompleted {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancelRun()
	<-done

	if gotMemBytes != 128<<20 {
		t.Fatalf("runner MemBytes = %d, want clamped %d", gotMemBytes, 128<<20)
	}
	if gotNetPolicy.MaxTotalBytes != 4096 {
		t.Fatalf("NetPolicy.MaxTotalBytes = %d, want clamped 4096", gotNetPolicy.MaxTotalBytes)
	}
	if rec == nil || rec.Status != workerqueue.StatusCompleted {
		t.Fatalf("job did not complete: %+v err=%v", rec, err)
	}
	if rec.CPUMS != 37 || rec.WallTimeMS != 250 || rec.PeakMemBytes != 32<<20 ||
		rec.IngressBytes != 1234 || rec.EgressBytes != 567 || rec.OOMKilled {
		t.Fatalf("completed workerqueue record metrics mismatch: %+v", rec)
	}
}
