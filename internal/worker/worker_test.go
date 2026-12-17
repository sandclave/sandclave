package worker

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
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
		NetPolicyJSON:     `{"default":"deny","allow_hosts":["api.github.com"],"allow_ports":[443,8080],"allow_private":true}`,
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
		NetPolicy:         netstack.Policy{MaxTotalBytes: 8192, AllowedPorts: []uint16{80, 443}},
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
	if gotNetPolicy.NetGuard.AllowPrivate {
		t.Fatal("worker must not allow AllowPrivate escalation from job NetPolicyJSON")
	}
	if len(gotNetPolicy.AllowedPorts) != 1 || gotNetPolicy.AllowedPorts[0] != 443 {
		t.Fatalf("AllowedPorts = %v, want [443]", gotNetPolicy.AllowedPorts)
	}
	if len(gotNetPolicy.NetGuard.AllowHosts) != 1 || gotNetPolicy.NetGuard.AllowHosts[0] != "api.github.com" {
		t.Fatalf("AllowHosts = %v, want [api.github.com]", gotNetPolicy.NetGuard.AllowHosts)
	}
	if rec == nil || rec.Status != workerqueue.StatusCompleted {
		t.Fatalf("job did not complete: %+v err=%v", rec, err)
	}
	if rec.CPUMS != 37 || rec.WallTimeMS != 250 || rec.PeakMemBytes != 32<<20 ||
		rec.IngressBytes != 1234 || rec.EgressBytes != 567 || rec.OOMKilled {
		t.Fatalf("completed workerqueue record metrics mismatch: %+v", rec)
	}
}

func TestWorkerMultiSlotQueueAndHostRAMBudget(t *testing.T) {
	const jobBytes = 64 << 20

	t.Run("multi-slot drains queued jobs up to concurrency", func(t *testing.T) {
		dir := t.TempDir()
		wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer wq.Close()
		blobs, _ := media.Open(filepath.Join(dir, "blobs"))
		h, _ := workerapi.New(workerapi.Config{Queue: wq, Blobs: blobs})
		srv := httptest.NewServer(h)
		defer srv.Close()

		plain, _, err := wq.MintToken(context.Background(), "w1", []string{"hk"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		var jobIDs []string
		for i := 0; i < 5; i++ {
			id, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{
				ID:        "ms-" + string(rune('a'+i)),
				Owner:     "bot|" + string(rune('a'+i)),
				UserUUID:  "u-" + string(rune('a'+i)),
				Scope:     "user:u-" + string(rune('a'+i)),
				Project:   "ws",
				Command:   "echo ok",
				Labels:    []string{"hk"},
				MemBytes:  jobBytes,
				TimeoutMS: 10000,
			})
			if err != nil {
				t.Fatal(err)
			}
			jobIDs = append(jobIDs, id)
		}

		var cur, maxActive atomic.Int32
		started := make(chan struct{}, 5)
		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
		defer releaseAll()

		ag, err := New(Config{
			WorkerID:          "w-slots",
			ServerURL:         srv.URL,
			Token:             plain,
			Labels:            []string{"hk"},
			Concurrency:       2,
			CacheDir:          filepath.Join(dir, "cache"),
			PollInterval:      15 * time.Millisecond,
			HeartbeatInterval: time.Second,
			Runner: func(rctx context.Context, _ ExecRequest) (*sandbox.Result, error) {
				n := cur.Add(1)
				for {
					prev := maxActive.Load()
					if n <= prev || maxActive.CompareAndSwap(prev, n) {
						break
					}
				}
				started <- struct{}{}
				select {
				case <-release:
				case <-rctx.Done():
				}
				cur.Add(-1)
				return &sandbox.Result{ExitCode: 0}, nil
			},
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		runCtx, cancelRun := context.WithTimeout(ctx, 10*time.Second)
		defer cancelRun()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = ag.Run(runCtx)
		}()

		waitTimer := time.NewTimer(5 * time.Second)
		for i := 0; i < 2; i++ {
			select {
			case <-started:
			case <-waitTimer.C:
				t.Fatalf("timed out waiting for slot %d/2 to start", i+1)
			}
		}
		waitTimer.Stop()

		time.Sleep(60 * time.Millisecond)
		if cur.Load() != 2 || maxActive.Load() != 2 {
			t.Fatalf("while 2 slots held: cur=%d maxActive=%d, want 2/2", cur.Load(), maxActive.Load())
		}
		releaseAll()

		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			allDone := true
			for _, id := range jobIDs {
				rec, gerr := wq.Get(ctx, id)
				if gerr != nil || rec == nil || rec.Status != workerqueue.StatusCompleted {
					allDone = false
					break
				}
			}
			if allDone {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancelRun()
		<-done

		for _, id := range jobIDs {
			rec, _ := wq.Get(ctx, id)
			if rec == nil || rec.Status != workerqueue.StatusCompleted {
				t.Fatalf("job %s did not complete: %+v", id, rec)
			}
		}
		if maxActive.Load() != 2 {
			t.Fatalf("max concurrent active slots = %d, want 2", maxActive.Load())
		}
	})

	t.Run("host RAM budget holds excess jobs queued until running slots free", func(t *testing.T) {
		const budgetBytes = 2 * jobBytes // Memory admits two jobs despite four slots.
		dir := t.TempDir()
		wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer wq.Close()
		blobs, _ := media.Open(filepath.Join(dir, "blobs"))
		h, _ := workerapi.New(workerapi.Config{Queue: wq, Blobs: blobs})
		srv := httptest.NewServer(h)
		defer srv.Close()

		plain, _, err := wq.MintToken(context.Background(), "w1", []string{"hk"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		var jobIDs []string
		for i := 0; i < 3; i++ {
			id, err := wq.Enqueue(ctx, workerqueue.EnqueueRequest{
				ID:        "ram-" + string(rune('a'+i)),
				Owner:     "bot|" + string(rune('a'+i)),
				UserUUID:  "u-" + string(rune('a'+i)),
				Scope:     "user:u-" + string(rune('a'+i)),
				Project:   "ws",
				Command:   "echo ok",
				Labels:    []string{"hk"},
				MemBytes:  jobBytes,
				TimeoutMS: 10000,
			})
			if err != nil {
				t.Fatal(err)
			}
			jobIDs = append(jobIDs, id)
		}

		var mu sync.Mutex
		var curMem, maxMem int64
		started := make(chan struct{}, 3)
		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
		defer releaseAll()

		ag, err := New(Config{
			WorkerID:            "w-ram",
			ServerURL:           srv.URL,
			Token:               plain,
			Labels:              []string{"hk"},
			Concurrency:         4,
			MaxTotalMemoryBytes: budgetBytes,
			CacheDir:            filepath.Join(dir, "cache"),
			PollInterval:        15 * time.Millisecond,
			HeartbeatInterval:   time.Second,
			Runner: func(rctx context.Context, req ExecRequest) (*sandbox.Result, error) {
				mu.Lock()
				curMem += req.Job.MemBytes
				if curMem > maxMem {
					maxMem = curMem
				}
				mu.Unlock()
				started <- struct{}{}
				select {
				case <-release:
				case <-rctx.Done():
				}
				mu.Lock()
				curMem -= req.Job.MemBytes
				mu.Unlock()
				return &sandbox.Result{ExitCode: 0}, nil
			},
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		runCtx, cancelRun := context.WithTimeout(ctx, 10*time.Second)
		defer cancelRun()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = ag.Run(runCtx)
		}()

		waitTimer := time.NewTimer(5 * time.Second)
		for i := 0; i < 2; i++ {
			select {
			case <-started:
			case <-waitTimer.C:
				t.Fatalf("timed out waiting for job %d/2 to start", i+1)
			}
		}
		waitTimer.Stop()

		time.Sleep(60 * time.Millisecond)
		mu.Lock()
		gotCur, gotMax := curMem, maxMem
		mu.Unlock()
		if gotCur != budgetBytes || gotMax != budgetBytes {
			t.Fatalf("while 2 jobs held: curMem=%d maxMem=%d, want %d bytes", gotCur, gotMax, budgetBytes)
		}
		releaseAll()

		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			allDone := true
			for _, id := range jobIDs {
				rec, gerr := wq.Get(ctx, id)
				if gerr != nil || rec == nil || rec.Status != workerqueue.StatusCompleted {
					allDone = false
					break
				}
			}
			if allDone {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancelRun()
		<-done

		for _, id := range jobIDs {
			rec, _ := wq.Get(ctx, id)
			if rec == nil || rec.Status != workerqueue.StatusCompleted {
				t.Fatalf("job %s did not complete: %+v", id, rec)
			}
		}
		if maxMem != budgetBytes {
			t.Fatalf("max concurrent host RAM = %d, want %d bytes", maxMem, budgetBytes)
		}
	})
}

type fakeJobNetHandle struct{}

func (fakeJobNetHandle) NetNSPath() string     { return "/tmp/fake-netns" }
func (fakeJobNetHandle) ResolvConf() string    { return "/tmp/fake-resolv" }
func (fakeJobNetHandle) Stats() netstack.Stats { return netstack.Stats{} }
func (fakeJobNetHandle) Close() error          { return nil }

func TestWorkerEgressOptOutGating(t *testing.T) {
	runWithOptOut := func(allowOptOut bool) netstack.Policy {
		var captured netstack.Policy
		a := &Agent{
			cfg: Config{
				AllowNetEgressOptOut: allowOptOut,
				NetPolicy: netstack.Policy{
					NetGuard: netguard.Policy{
						Egress: netguard.EgressConfig{
							Interface: "eth1",
							ProxyURL:  "http://127.0.0.1:3128",
						},
					},
				},
				NetFactory: func(pol netstack.Policy, _ *slog.Logger) (JobNetworkHandle, error) {
					captured = pol
					return fakeJobNetHandle{}, nil
				},
				Runner: func(_ context.Context, _ ExecRequest) (*sandbox.Result, error) {
					return &sandbox.Result{ExitCode: 0}, nil
				},
			},
			log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		_, _, err := a.runSandbox(context.Background(), workerapi.JobPayload{
			ID:            "job-1",
			Network:       "public",
			NetPolicyJSON: `{"egress_direct":true}`,
		}, t.TempDir(), nil)
		if err != nil {
			t.Fatalf("runSandbox(allowOptOut=%v): %v", allowOptOut, err)
		}
		return captured
	}

	// Default AllowNetEgressOptOut=false ignores jobGuard.EgressDirect.
	gotLocked := runWithOptOut(false)
	if gotLocked.NetGuard.Egress.ProxyURL != "http://127.0.0.1:3128" || gotLocked.NetGuard.Egress.Interface != "eth1" || gotLocked.NetGuard.EgressDirect {
		t.Fatalf("worker must ignore egress_direct when AllowNetEgressOptOut=false: %+v", gotLocked.NetGuard)
	}

	// When AllowNetEgressOptOut=true and jobGuard.EgressDirect=true, worker clears egress.
	gotAllowed := runWithOptOut(true)
	if !gotAllowed.NetGuard.Egress.IsZero() || !gotAllowed.NetGuard.EgressDirect {
		t.Fatalf("worker should honor egress_direct when AllowNetEgressOptOut=true: %+v", gotAllowed.NetGuard)
	}
}
