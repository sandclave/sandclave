package worker_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/sandclave/sandclave/internal/builtins"
	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/scheduler"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shelljobs"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/s3media"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/vm"
	"github.com/sandclave/sandclave/internal/worker"
	"github.com/sandclave/sandclave/internal/worker/netstack"
	"github.com/sandclave/sandclave/internal/workerapi"
)

type e2eEnv struct {
	rt        runtime.Store
	blobs     media.Store
	fm        *files.Manager
	wq        *workerqueue.Store
	shellJobs *shelljobs.Service
	sched     *scheduler.Service
	sup       *supervisor.Supervisor
	agent     *worker.Agent
	server    *httptest.Server
	blobGets  atomic.Int64
	blobPuts  atomic.Int64
}

func newE2EEnv(t *testing.T, execFn worker.ExecFunc, onRecord chan string) *e2eEnv {
	return newE2EEnvWithNet(t, execFn, onRecord, nil)
}

func newE2EEnvWithNet(t *testing.T, execFn worker.ExecFunc, onRecord chan string, netFactory func(netstack.Policy, *slog.Logger) (worker.JobNetworkHandle, error)) *e2eEnv {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	blobs, err := media.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := runtime.OpenSQLite(filepath.Join(dir, "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	fm := files.New(blobs, rt, time.Hour, 4<<20, log)
	wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wq.Close() })

	envs := sandbox.NewEnvs(dir, map[string]sandbox.EnvSpec{
		"default": {Rootfs: filepath.Join(dir, "rootfs"), Env: map[string]string{"ENV": "e2e"}},
	}, nil)

	cfg := shelljobs.Config{
		Concurrency: 2,
		PerScope:    2,
		Timeout:     10 * time.Second,
		MaxTimeout:  30 * time.Second,
		Remote:      true,
	}
	ws := workspace.New(filepath.Join(dir, "ws"), fm, log)
	svc := shelljobs.New(cfg, nil, envs, ws, fm, log)
	svc.SetWorkerQueue(wq)

	var env e2eEnv
	env.rt = rt
	env.blobs = blobs
	env.fm = fm
	env.wq = wq
	env.shellJobs = svc

	sched := scheduler.New(log)
	sched.SetPollInterval(15 * time.Millisecond)
	schedCtx, cancelSched := context.WithCancel(context.Background())
	t.Cleanup(cancelSched)
	if err := sched.SetStore(schedCtx, filepath.Join(dir, "timers.db"), "core-inst-1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sched.Close() })
	env.sched = sched

	gw := gateway.NewRegistry(log)
	defs := map[string]*supervisor.AgentDef{
		"tester": {
			Info: &session.Info{Name: "tester", HistoryBudget: 100},
			Handlers: map[string]session.OpHandler{
				"probe.record": func(_ context.Context, op session.Op) (string, bool) {
					if onRecord != nil {
						onRecord <- op.Text
					}
					return "true", true
				},
				"test.shell_start": func(ctx context.Context, op session.Op) (string, bool) {
					job, err := svc.Start(ctx, shelljobs.Request{
						Owner:   "tester|chat1",
						Scope:   "user:u1",
						Agent:   "tester",
						Command: op.Text,
						Profile: shelljobs.Profile{Environment: "default", Project: "workspace"},
					}, nil)
					if err != nil {
						return "", false
					}
					return fmt.Sprintf("%q", job.ID), true
				},
			},
			LoopSrc: fmt.Sprintf("// af-prelude-version: %d\n", vm.PreludeVersion) + `function loop() {
  while (true) {
    const m = session.inbox();
    if (m.type === "user" && m.text === "start-timer") {
      scheduler.after(0.25);
      af.op({ type: "probe.record", text: "timer-armed" });
    } else if (m.type === "user" && m.text === "start-job") {
      const id = af.op({ type: "test.shell_start", text: m.payload && m.payload.cmd ? m.payload.cmd : "run-job" });
      af.op({ type: "probe.record", text: "job-armed:" + id });
    } else if (m.type === "timer") {
      af.op({ type: "probe.record", text: "woke:timer:" + m.payload.timer_id });
    } else if (m.type === "shell.result") {
      af.op({ type: "probe.record", text: "woke:job:" + m.payload.id + ":" + m.payload.state });
    }
  }
}`,
		},
	}

	sup := supervisor.New(defs, gw, pool.New(2), nil, log)
	sup.SetScheduler(sched)
	sup.SetIdleUnload(35 * time.Millisecond)
	supCtx, cancelSup := context.WithCancel(context.Background())
	sup.Start(supCtx)
	t.Cleanup(func() {
		cancelSup()
		wCtx, wCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer wCancel()
		sup.Wait(wCtx)
	})
	env.sup = sup

	svc.SetRemoteDone(func(rec *workerqueue.JobRecord, job shelljobs.Job) {
		msg := session.Message{
			ID:      "shell:" + job.ID,
			Type:    "shell.result",
			From:    "system:shell",
			Ts:      time.Now().Unix(),
			Payload: shellops.JobMap(job),
			Provenance: &session.Provenance{
				Kind:      "shell",
				Principal: "session:" + rec.Owner,
			},
		}
		_ = sup.Deliver(rec.Agent, rec.SessionKey, msg)
	})

	wapi, err := workerapi.New(workerapi.Config{
		Queue:      wq,
		Blobs:      blobs,
		OnComplete: svc.HandleRemoteComplete,
		Log:        log,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, workerapi.Prefix+"/blobs/") {
			switch r.Method {
			case http.MethodGet:
				env.blobGets.Add(1)
			case http.MethodPut:
				env.blobPuts.Add(1)
			}
		}
		wapi.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	env.server = srv

	tok, _, err := wq.MintToken(context.Background(), "e2e-worker", []string{"gpu", "linux"})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := worker.New(worker.Config{
		WorkerID:          "wrk-e2e-1",
		Name:              "e2e-worker-host",
		ServerURL:         srv.URL,
		Token:             tok,
		Labels:            []string{"gpu", "linux"},
		Concurrency:       2,
		CacheDir:          filepath.Join(dir, "worker-cache"),
		CacheMaxBytes:     64 << 20,
		PollInterval:      15 * time.Millisecond,
		HeartbeatInterval: 40 * time.Millisecond,
		Runner:            execFn,
		NetFactory:        netFactory,
		Log:               log,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.agent = ag

	agCtx, cancelAg := context.WithCancel(context.Background())
	doneAg := make(chan struct{})
	go func() {
		defer close(doneAg)
		_ = ag.Run(agCtx)
	}()
	t.Cleanup(func() {
		cancelAg()
		<-doneAg
	})

	return &env
}

func waitRecorded(t *testing.T, ch <-chan string, prefix string) string {
	t.Helper()
	deadline := time.After(6 * time.Second)
	for {
		select {
		case got := <-ch:
			if prefix == "" || strings.HasPrefix(got, prefix) {
				return got
			}
		case <-deadline:
			t.Fatalf("timed out waiting for recorded event with prefix %q", prefix)
			return ""
		}
	}
}

func waitForCondition(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func readProjectFile(t *testing.T, env *e2eEnv, scope, project, path string) string {
	t.Helper()
	e, err := env.fm.Get(context.Background(), scope, project, path)
	if err != nil {
		t.Fatalf("fm.Get(%s): %v", path, err)
	}
	data, err := env.blobs.ReadAll(e.Handle, 1<<20)
	if err != nil {
		t.Fatalf("blobs.ReadAll(%s): %v", path, err)
	}
	return string(data)
}

func TestWorkerE2E_DeltaCache_LiveTail_Cancel_Conflict_And_DetachedWakeup(t *testing.T) {
	ctx := context.Background()

	t.Run("CacheDeltaAndZeroRedundantBlobFetches", func(t *testing.T) {
		execFn := func(_ context.Context, req worker.ExecRequest) (*sandbox.Result, error) {
			if err := os.WriteFile(filepath.Join(req.WorkDir, "out.txt"), []byte("built:"+req.Job.Command), 0o644); err != nil {
				return nil, err
			}
			return &sandbox.Result{ExitCode: 0, Stdout: "ok\n"}, nil
		}
		env := newE2EEnv(t, execFn, nil)

		if _, err := env.fm.Put(ctx, "user:u1", "workspace", "keep.txt", strings.NewReader("unchanged-data"), "text/plain"); err != nil {
			t.Fatal(err)
		}
		if _, err := env.fm.Put(ctx, "user:u1", "workspace", "var.txt", strings.NewReader("v1"), "text/plain"); err != nil {
			t.Fatal(err)
		}

		res1, err := env.shellJobs.Run(ctx, shelljobs.Request{
			Owner:   "tester|s1",
			Scope:   "user:u1",
			Command: "step1",
			Profile: shelljobs.Profile{Environment: "default", Project: "workspace"},
		})
		if err != nil || res1.ExitCode != 0 {
			t.Fatalf("run1 failed: res=%+v err=%v", res1, err)
		}
		misses1 := env.agent.Cache().Misses.Load()
		hits1 := env.agent.Cache().Hits.Load()
		gets1 := env.blobGets.Load()
		if misses1 != 2 || hits1 != 0 || gets1 != 2 {
			t.Fatalf("after run1 misses=%d hits=%d blobGets=%d, want 2/0/2", misses1, hits1, gets1)
		}

		// Modify only var.txt; keep.txt (and out.txt from run1 if cached) should hit NVMe cache.
		if _, err := env.fm.Put(ctx, "user:u1", "workspace", "var.txt", strings.NewReader("v2"), "text/plain"); err != nil {
			t.Fatal(err)
		}

		res2, err := env.shellJobs.Run(ctx, shelljobs.Request{
			Owner:   "tester|s1",
			Scope:   "user:u1",
			Command: "step2",
			Profile: shelljobs.Profile{Environment: "default", Project: "workspace"},
		})
		if err != nil || res2.ExitCode != 0 {
			t.Fatalf("run2 failed: res=%+v err=%v", res2, err)
		}
		misses2 := env.agent.Cache().Misses.Load()
		hits2 := env.agent.Cache().Hits.Load()
		gets2 := env.blobGets.Load()
		if hits2 < 1 {
			t.Fatalf("expected cache hits for unchanged blobs, got hits2=%d", hits2)
		}
		if gets2-gets1 != 1 {
			t.Fatalf("expected exactly 1 new blob GET on delta run (got %d-%d=%d)", gets2, gets1, gets2-gets1)
		}
		if misses2-misses1 != 1 {
			t.Fatalf("expected exactly 1 cache miss on delta run (got %d)", misses2-misses1)
		}
	})

	t.Run("LiveTailingAndCrossPodCancel", func(t *testing.T) {
		cancelled := make(chan struct{})
		started := make(chan struct{})
		var onceStart sync.Once
		execFn := func(ctx context.Context, req worker.ExecRequest) (*sandbox.Result, error) {
			if req.OnOutput != nil {
				req.OnOutput("stdout", []byte("streaming-chunk-1\n"))
			}
			onceStart.Do(func() { close(started) })
			<-ctx.Done()
			close(cancelled)
			return &sandbox.Result{ExitCode: 137}, ctx.Err()
		}
		env := newE2EEnv(t, execFn, nil)

		job, err := env.shellJobs.Start(ctx, shelljobs.Request{
			Owner:   "tester|cancel1",
			Scope:   "user:cancel",
			Command: "long-tail",
			Profile: shelljobs.Profile{Environment: "default", Project: "workspace"},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		<-started

		waitForCondition(t, "live stdout tail", func() bool {
			st, err := env.shellJobs.Status(ctx, "tester|cancel1", job.ID)
			return err == nil && strings.Contains(st.Stdout, "streaming-chunk-1")
		})

		otherPodSvc := shelljobs.New(shelljobs.Config{Remote: true}, nil, sandbox.NewEnvs(t.TempDir(), nil, nil), nil, env.fm, slog.New(slog.NewTextHandler(io.Discard, nil)))
		otherPodSvc.SetWorkerQueue(env.wq)
		cancelledJob, err := otherPodSvc.Cancel(ctx, "tester|cancel1", job.ID)
		if err != nil {
			t.Fatalf("cross-pod cancel failed: %v", err)
		}
		if cancelledJob.State != shelljobs.JobRunning && cancelledJob.State != shelljobs.JobCancelled {
			t.Fatalf("cancelledJob.State = %q, want running or cancelled", cancelledJob.State)
		}

		select {
		case <-cancelled:
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not receive cancellation through heartbeat")
		}
		waitForCondition(t, "final cancelled job status", func() bool {
			st, err := env.shellJobs.Status(ctx, "tester|cancel1", job.ID)
			return err == nil && st.State == shelljobs.JobCancelled
		})
	})

	t.Run("CASConflictOnConcurrentEdit", func(t *testing.T) {
		var envRef *e2eEnv
		execFn := func(_ context.Context, req worker.ExecRequest) (*sandbox.Result, error) {
			if _, err := envRef.fm.Put(context.Background(), "user:cas", "workspace", "shared.txt", strings.NewReader("core-v2"), "text/plain"); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(req.WorkDir, "shared.txt"), []byte("worker-stale"), 0o644); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(req.WorkDir, "clean.txt"), []byte("worker-clean"), 0o644); err != nil {
				return nil, err
			}
			return &sandbox.Result{ExitCode: 0}, nil
		}
		env := newE2EEnv(t, execFn, nil)
		envRef = env

		if _, err := env.fm.Put(ctx, "user:cas", "workspace", "shared.txt", strings.NewReader("v1"), "text/plain"); err != nil {
			t.Fatal(err)
		}
		res, err := env.shellJobs.Run(ctx, shelljobs.Request{
			Owner:   "tester|cas",
			Scope:   "user:cas",
			Command: "edit",
			Profile: shelljobs.Profile{Environment: "default", Project: "workspace"},
		})
		if err != nil {
			t.Fatalf("run failed: %v", err)
		}
		if res.Changes == nil || len(res.Changes.Conflicts) != 1 || res.Changes.Conflicts[0] != "shared.txt" {
			t.Fatalf("conflicts = %+v, want [shared.txt]", res.Changes)
		}
		if got := readProjectFile(t, env, "user:cas", "workspace", "shared.txt"); got != "core-v2" {
			t.Fatalf("shared.txt content = %q, want core-v2", got)
		}
		if got := readProjectFile(t, env, "user:cas", "workspace", "clean.txt"); got != "worker-clean" {
			t.Fatalf("clean.txt content = %q, want worker-clean", got)
		}
	})

	t.Run("DetachedSupervisorWakeupAfterIdleUnload", func(t *testing.T) {
		releaseJob := make(chan struct{})
		jobEntered := make(chan struct{})
		var onceJob sync.Once
		execFn := func(_ context.Context, req worker.ExecRequest) (*sandbox.Result, error) {
			onceJob.Do(func() { close(jobEntered) })
			<-releaseJob
			return &sandbox.Result{ExitCode: 0, Stdout: "worker-done\n"}, nil
		}
		recorded := make(chan string, 16)
		env := newE2EEnv(t, execFn, recorded)

		if err := env.sup.Deliver("tester", "chat1", session.Message{
			ID: "u-timer", Type: "user", From: "user:t", Text: "start-timer", Ts: time.Now().Unix(),
		}); err != nil {
			t.Fatal(err)
		}
		if got := waitRecorded(t, recorded, "timer-armed"); got != "timer-armed" {
			t.Fatalf("got %q", got)
		}
		time.Sleep(50 * time.Millisecond)
		env.sup.SweepIdle()
		waitForCondition(t, "session unload with durable timer", func() bool {
			rows, _, _ := env.sup.Snapshot()
			return len(rows) == 0
		})

		wokeTimer := waitRecorded(t, recorded, "woke:timer:")
		if !strings.HasPrefix(wokeTimer, "woke:timer:") {
			t.Fatalf("unexpected timer wake: %q", wokeTimer)
		}

		if err := env.sup.Deliver("tester", "chat1", session.Message{
			ID: "u-job", Type: "user", From: "user:t", Text: "start-job", Ts: time.Now().Unix(),
		}); err != nil {
			t.Fatal(err)
		}
		_ = waitRecorded(t, recorded, "job-armed:")
		select {
		case <-jobEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("worker never entered job")
		}
		time.Sleep(50 * time.Millisecond)
		env.sup.SweepIdle()
		waitForCondition(t, "session unload with remote job in flight", func() bool {
			rows, _, _ := env.sup.Snapshot()
			return len(rows) == 0
		})

		close(releaseJob)
		wokeJob := waitRecorded(t, recorded, "woke:job:")
		if !strings.HasSuffix(wokeJob, ":finished") {
			t.Fatalf("wokeJob = %q, want :finished suffix", wokeJob)
		}
	})

	t.Run("PublicNetworkIsolatedNetNS", func(t *testing.T) {
		var factoryCalls atomic.Int32
		var closed atomic.Bool
		var gotNetNS, gotResolv string

		fakeFactory := func(_ netstack.Policy, _ *slog.Logger) (worker.JobNetworkHandle, error) {
			factoryCalls.Add(1)
			return &stubJobNet{
				netNS:  "/proc/4242/fd/17",
				resolv: "/tmp/afw-net-test/resolv.conf",
				stats:  netstack.Stats{EgressBytes: 512, IngressBytes: 1024, TotalConns: 1},
				onClose: func() {
					closed.Store(true)
				},
			}, nil
		}
		execFn := func(_ context.Context, req worker.ExecRequest) (*sandbox.Result, error) {
			gotNetNS = req.NetNSPath
			gotResolv = req.ResolvConf
			return &sandbox.Result{ExitCode: 0, Stdout: "net-ok\n"}, nil
		}
		env := newE2EEnvWithNet(t, execFn, nil, fakeFactory)

		// First run with network: "none" must NOT provision a netns.
		resNone, err := env.shellJobs.Run(ctx, shelljobs.Request{
			Owner:   "tester|s1",
			Scope:   "user:u1",
			Command: "offline-cmd",
			Profile: shelljobs.Profile{Environment: "default", Project: "workspace", Network: "none"},
		})
		if err != nil || resNone.ExitCode != 0 {
			t.Fatalf("offline run failed: res=%+v err=%v", resNone, err)
		}
		if factoryCalls.Load() != 0 || gotNetNS != "" || gotResolv != "" {
			t.Fatalf("network=none unexpectedly called NetFactory (%d) or populated paths (%q, %q)", factoryCalls.Load(), gotNetNS, gotResolv)
		}

		// Second run with network: "public" must provision, inject, and close netns.
		resPub, err := env.shellJobs.Run(ctx, shelljobs.Request{
			Owner:   "tester|s1",
			Scope:   "user:u1",
			Command: "online-cmd",
			Profile: shelljobs.Profile{Environment: "default", Project: "workspace", Network: "public"},
		})
		if err != nil || resPub.ExitCode != 0 {
			t.Fatalf("public run failed: res=%+v err=%v", resPub, err)
		}
		if factoryCalls.Load() != 1 {
			t.Fatalf("factoryCalls = %d, want 1", factoryCalls.Load())
		}
		if gotNetNS != "/proc/4242/fd/17" || gotResolv != "/tmp/afw-net-test/resolv.conf" {
			t.Fatalf("runner got NetNSPath=%q ResolvConf=%q", gotNetNS, gotResolv)
		}
		if !closed.Load() {
			t.Fatal("expected JobNetworkHandle.Close to be called after job completion")
		}
	})

	t.Run("PresignedS3DirectBlobTransfers", func(t *testing.T) {
		dir := t.TempDir()
		log := slog.New(slog.NewTextHandler(io.Discard, nil))

		var mu sync.Mutex
		s3Objects := map[string][]byte{}
		proofs := map[string]string{}
		var s3Gets, s3Puts atomic.Int64
		s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			key := strings.TrimPrefix(r.URL.Path, "/")
			switch r.Method {
			case http.MethodPut:
				b, _ := io.ReadAll(r.Body)
				s3Objects[key] = b
				proofs[key] = r.Header.Get("X-Amz-Meta-Sandclave-Upload")
				// Count direct worker uploads (presigned PUT URLs have X-Amz-Signature).
				if r.URL.Query().Get("X-Amz-Signature") != "" {
					s3Puts.Add(1)
				}
				w.WriteHeader(http.StatusOK)
			case http.MethodHead:
				if _, ok := s3Objects[key]; ok {
					w.Header().Set("X-Amz-Meta-Sandclave-Upload", proofs[key])
					w.Header().Set("Content-Length", fmt.Sprint(len(s3Objects[key])))
					w.WriteHeader(http.StatusOK)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			case http.MethodGet:
				if r.URL.Query().Get("X-Amz-Signature") != "" {
					s3Gets.Add(1)
				}
				if b, ok := s3Objects[key]; ok {
					_, _ = w.Write(b)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer s3Srv.Close()

		blobs, err := s3media.New(config.MediaS3{
			Bucket:         "media-bucket",
			Region:         "us-east-1",
			Endpoint:       s3Srv.URL,
			PublicEndpoint: s3Srv.URL,
			AccessKey:      "AKID",
			SecretKey:      "SECRET",
		})
		if err != nil {
			t.Fatal(err)
		}
		rt, err := runtime.OpenSQLite(filepath.Join(dir, "runtime.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.Close() })

		fm := files.New(blobs, rt, time.Hour, 4<<20, log)
		wq, err := workerqueue.Open(filepath.Join(dir, "wq.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = wq.Close() })

		envs := sandbox.NewEnvs(dir, map[string]sandbox.EnvSpec{"default": {Rootfs: t.TempDir()}}, log)
		ws := workspace.New(filepath.Join(dir, "ws"), fm, log)
		svc := shelljobs.New(shelljobs.Config{
			Concurrency: 2,
			PerScope:    2,
			Timeout:     10 * time.Second,
			MaxTimeout:  30 * time.Second,
			Remote:      true,
		}, nil, envs, ws, fm, log)
		svc.SetWorkerQueue(wq)
		wapi, err := workerapi.New(workerapi.Config{
			Queue:      wq,
			Blobs:      blobs,
			OnComplete: svc.HandleRemoteComplete,
			Log:        log,
		})
		if err != nil {
			t.Fatal(err)
		}

		var coreProxyGets, coreProxyPuts atomic.Int64
		coreSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, workerapi.Prefix+"/blobs/") && r.URL.Path != workerapi.Prefix+"/blobs/presign-put" {
				switch r.Method {
				case http.MethodGet:
					coreProxyGets.Add(1)
				case http.MethodPut:
					coreProxyPuts.Add(1)
				}
			}
			wapi.ServeHTTP(w, r)
		}))
		defer coreSrv.Close()

		tok, _, err := wq.MintToken(ctx, "s3-worker", []string{"hk"})
		if err != nil {
			t.Fatal(err)
		}
		execFn := func(_ context.Context, req worker.ExecRequest) (*sandbox.Result, error) {
			inBytes, rerr := os.ReadFile(filepath.Join(req.WorkDir, "input.txt"))
			if rerr != nil {
				return nil, rerr
			}
			if err := os.WriteFile(filepath.Join(req.WorkDir, "result.txt"), []byte("processed:"+string(inBytes)), 0o644); err != nil {
				return nil, err
			}
			return &sandbox.Result{ExitCode: 0, Stdout: "s3-ok\n"}, nil
		}
		ag, err := worker.New(worker.Config{
			WorkerID:          "wrk-s3",
			Name:              "hk-s3",
			ServerURL:         coreSrv.URL,
			Token:             tok,
			Labels:            []string{"hk"},
			Concurrency:       1,
			CacheDir:          filepath.Join(dir, "cache"),
			PollInterval:      15 * time.Millisecond,
			HeartbeatInterval: 40 * time.Millisecond,
			Runner:            execFn,
			Log:               log,
		})
		if err != nil {
			t.Fatal(err)
		}
		agCtx, cancelAg := context.WithCancel(context.Background())
		doneAg := make(chan struct{})
		go func() {
			defer close(doneAg)
			_ = ag.Run(agCtx)
		}()
		t.Cleanup(func() {
			cancelAg()
			<-doneAg
		})

		if _, err := fm.Put(ctx, "user:u1", "ws", "input.txt", strings.NewReader("from-tos"), "text/plain"); err != nil {
			t.Fatal(err)
		}

		res, err := svc.Run(ctx, shelljobs.Request{
			Owner:   "tester|s1",
			Scope:   "user:u1",
			Command: "transform",
			Profile: shelljobs.Profile{Environment: "default", Project: "ws"},
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("presigned S3 job failed: res=%+v err=%v", res, err)
		}
		if s3Gets.Load() != 1 || s3Puts.Load() != 1 {
			t.Fatalf("expected 1 presigned S3 GET and 1 presigned S3 PUT, got gets=%d puts=%d", s3Gets.Load(), s3Puts.Load())
		}
		if coreProxyGets.Load() != 0 || coreProxyPuts.Load() != 0 {
			t.Fatalf("core HTTP proxy should be bypassed, got gets=%d puts=%d", coreProxyGets.Load(), coreProxyPuts.Load())
		}

		entry, err := fm.Get(ctx, "user:u1", "ws", "result.txt")
		if err != nil {
			t.Fatalf("fm.Get(result.txt): %v", err)
		}
		got, err := blobs.ReadAll(entry.Handle, 1<<20)
		if err != nil || string(got) != "processed:from-tos" {
			t.Fatalf("result.txt = %q err=%v", got, err)
		}

		// Second job in another project writing the same output outside its own manifest
		// must prove possession via its own presigned S3 PUT rather than probing existence.
		if _, err := fm.Put(ctx, "user:u1", "ws2", "input.txt", strings.NewReader("from-tos"), "text/plain"); err != nil {
			t.Fatal(err)
		}
		res2, err := svc.Run(ctx, shelljobs.Request{
			Owner:   "tester|s1",
			Scope:   "user:u1",
			Command: "transform-2",
			Profile: shelljobs.Profile{Environment: "default", Project: "ws2"},
		})
		if err != nil || res2.ExitCode != 0 {
			t.Fatalf("second job failed: res=%+v err=%v", res2, err)
		}
		if s3Puts.Load() != 2 || coreProxyPuts.Load() != 0 {
			t.Fatalf("expected second job to upload via presigned S3 PUT without oracle dedupe, s3Puts=%d coreProxyPuts=%d", s3Puts.Load(), coreProxyPuts.Load())
		}
	})
}

type stubJobNet struct {
	netNS   string
	resolv  string
	stats   netstack.Stats
	onClose func()
}

func (s *stubJobNet) NetNSPath() string     { return s.netNS }
func (s *stubJobNet) ResolvConf() string    { return s.resolv }
func (s *stubJobNet) Stats() netstack.Stats { return s.stats }
func (s *stubJobNet) Close() error {
	if s.onClose != nil {
		s.onClose()
	}
	return nil
}
