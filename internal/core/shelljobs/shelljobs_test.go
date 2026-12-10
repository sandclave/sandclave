package shelljobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

// fakeRunner stands in for the sandbox: it runs a Go function against the
// workspace directory instead of a command in gVisor.
type fakeRunner struct {
	mu          sync.Mutex
	specs       []sandbox.Spec
	run         func(ctx context.Context, spec sandbox.Spec) (*sandbox.Result, error)
	unavailable error
	active      atomic.Int32
	peak        atomic.Int32
}

func (f *fakeRunner) Available() error { return f.unavailable }

func (f *fakeRunner) Run(ctx context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	run := f.run
	f.mu.Unlock()
	n := f.active.Add(1)
	defer f.active.Add(-1)
	for {
		peak := f.peak.Load()
		if n <= peak || f.peak.CompareAndSwap(peak, n) {
			break
		}
	}
	if run == nil {
		return &sandbox.Result{}, nil
	}
	return run(ctx, spec)
}

func (f *fakeRunner) last(t *testing.T) sandbox.Spec {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.specs) == 0 {
		t.Fatal("the runner was never called")
	}
	return f.specs[len(f.specs)-1]
}

type fixture struct {
	t      *testing.T
	fm     *files.Manager
	runner *fakeRunner
	svc    *Service
	rows   runtime.Rows
}

const scope = "user:u1"

func newFixture(t *testing.T, cfg Config) *fixture {
	t.Helper()
	blobs, err := media.Open(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.Close() })
	quiet := slog.New(slog.DiscardHandler)
	fm := files.New(blobs, rt, time.Hour, 1<<20, quiet)
	envs := sandbox.NewEnvs(t.TempDir(), map[string]sandbox.EnvSpec{
		"python": {Rootfs: t.TempDir(), Env: map[string]string{"LANG": "C", "FROM": "environment"}},
		"node":   {Rootfs: t.TempDir()},
	}, nil)
	runner := &fakeRunner{}
	svc := New(cfg, runner, envs, workspace.New(filepath.Join(t.TempDir(), "ws"), fm, nil), fm, nil)
	return &fixture{t: t, fm: fm, runner: runner, svc: svc, rows: rt}
}

func (f *fixture) put(project, path, content string) {
	f.t.Helper()
	if _, err := f.fm.Put(context.Background(), scope, project, path, strings.NewReader(content), "text/plain"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) stored(project, path string) string {
	f.t.Helper()
	e, err := f.fm.Get(context.Background(), scope, project, path)
	if err != nil {
		return ""
	}
	b, _ := f.fm.ReadBlob(context.Background(), e.Handle, 1<<20)
	return string(b)
}

func req(command string) Request {
	return Request{Scope: scope, Owner: "agent|s1", Command: command, Profile: Profile{Environment: "python", Project: "site"}}
}

func TestRunGivesTheCommandTheProjectAndStoresWhatItChanged(t *testing.T) {
	f := newFixture(t, Config{})
	f.put("site", "in.txt", "given")
	f.runner.run = func(_ context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
		in, err := os.ReadFile(filepath.Join(spec.Workspace, "in.txt"))
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(spec.Workspace, "out.txt"), []byte("made from "+string(in)), 0o644); err != nil {
			return nil, err
		}
		return &sandbox.Result{Stdout: "ok\n", ExitCode: 3, Duration: time.Second}, nil
	}
	res, err := f.svc.Run(context.Background(), req("make"))
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Stdout != "ok\n" || res.Project != "site" || res.Environment != "python" {
		t.Errorf("result = %+v", res)
	}
	if got := res.Changes.Changed; len(got) != 1 || got[0] != "out.txt" {
		t.Errorf("changed = %v", got)
	}
	if got := f.stored("site", "out.txt"); got != "made from given" {
		t.Errorf("out.txt in the store = %q", got)
	}
	spec := f.runner.last(t)
	if spec.Command != "make" || spec.Timeout != 60*time.Second || spec.Limits.PIDs != 512 || spec.Limits.MemoryBytes != 1<<30 {
		t.Errorf("spec = %+v, want the command with the default limits", spec)
	}
	if spec.Env["LANG"] != "C" {
		t.Errorf("the environment's variables did not reach the job: %v", spec.Env)
	}
}

func TestSettingsLayerCallOverManifestOverProfile(t *testing.T) {
	f := newFixture(t, Config{MaxTimeout: 5 * time.Minute})
	f.put("site", "app/x", "1")
	f.put("site", "lib/x", "1")
	f.put("site", ManifestPath, "environment: node\nworkdir: app\ntimeout: 90s\nenv: {FROM: manifest, M: \"1\"}\nignore: [\"dist/\"]\n")
	r := req("true")
	r.Profile.WorkDir = "lib"
	r.Profile.Timeout = 10 * time.Second
	r.Profile.Env = map[string]string{"FROM": "profile", "P": "1"}
	r.Profile.MemoryBytes = 256 << 20

	if _, err := f.svc.Run(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	spec := f.runner.last(t)
	if spec.WorkDir != "app" || spec.Timeout != 90*time.Second {
		t.Errorf("workdir %q, timeout %s: the manifest should override the profile", spec.WorkDir, spec.Timeout)
	}
	if spec.Env["FROM"] != "manifest" || spec.Env["P"] != "1" || spec.Env["M"] != "1" {
		t.Errorf("env = %v", spec.Env)
	}
	if spec.Limits.MemoryBytes != 256<<20 {
		t.Errorf("a profile's lower memory limit was not applied: %d", spec.Limits.MemoryBytes)
	}

	r.WorkDir, r.Timeout, r.Environment = "lib", time.Hour, "python"
	r.Env = map[string]string{"FROM": "call"}
	r.Profile.MemoryBytes = 8 << 30
	if _, err := f.svc.Run(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	spec = f.runner.last(t)
	if spec.WorkDir != "lib" || spec.Env["FROM"] != "call" || spec.Env["LANG"] != "C" {
		t.Errorf("the call's settings did not win: workdir %q, env %v", spec.WorkDir, spec.Env)
	}
	if spec.Timeout != 5*time.Minute {
		t.Errorf("timeout = %s, want it capped at the deployment's 5m", spec.Timeout)
	}
	if spec.Limits.MemoryBytes != 1<<30 {
		t.Errorf("a profile raised the memory limit past the deployment's: %d", spec.Limits.MemoryBytes)
	}
}

func TestManifestIgnorePatternsApply(t *testing.T) {
	f := newFixture(t, Config{})
	f.put("site", ManifestPath, "ignore: [\"dist/\"]\n")
	f.runner.run = func(_ context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
		_ = os.MkdirAll(filepath.Join(spec.Workspace, "dist"), 0o755)
		_ = os.WriteFile(filepath.Join(spec.Workspace, "dist", "app.js"), []byte("built"), 0o644)
		_ = os.WriteFile(filepath.Join(spec.Workspace, "kept.txt"), []byte("kept"), 0o644)
		return &sandbox.Result{}, nil
	}
	res, err := f.svc.Run(context.Background(), req("build"))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Changes.Changed; len(got) != 1 || got[0] != "kept.txt" {
		t.Errorf("changed = %v, want dist/ left out", got)
	}
}

func TestRequestsThatCannotRunSayWhy(t *testing.T) {
	f := newFixture(t, Config{})
	f.put("bad", ManifestPath, "image: evil:latest\n")
	f.put("slow", ManifestPath, "timeout: soon\n")
	cases := []struct {
		name string
		edit func(*Request)
		want string
	}{
		{"no command", func(r *Request) { r.Command = " " }, "missing command"},
		{"no scope", func(r *Request) { r.Scope = "" }, "no scope"},
		{"bad project", func(r *Request) { r.Project = "a|b" }, "not a usable project name"},
		{"unknown environment", func(r *Request) { r.Environment = "rust" }, `unknown environment "rust" (declared: node, python)`},
		{"no environment", func(r *Request) { r.Profile.Environment = "" }, "no environment is configured"},
		{"missing workdir", func(r *Request) { r.WorkDir = "nope" }, `workdir "nope" does not exist`},
		{"manifest with an image", func(r *Request) { r.Project = "bad" }, "it may set environment, env, workdir, timeout, ignore and packages"},
		{"manifest timeout", func(r *Request) { r.Project = "slow" }, "unusable timeout"},
		{"env name", func(r *Request) { r.Env = map[string]string{"A=B": "1"} }, "not a usable environment variable name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := req("true")
			tc.edit(&r)
			_, err := f.svc.Run(context.Background(), r)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Run = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}

	f.runner.unavailable = fmt.Errorf("%w: no runsc", sandbox.ErrUnavailable)
	if _, err := f.svc.Run(context.Background(), req("true")); !errors.Is(err, sandbox.ErrUnavailable) {
		t.Errorf("an unavailable sandbox gave %v", err)
	}
}

func TestAFailedSandboxStillKeepsWhatTheCommandWrote(t *testing.T) {
	f := newFixture(t, Config{})
	f.runner.run = func(_ context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
		_ = os.WriteFile(filepath.Join(spec.Workspace, "partial.txt"), []byte("half"), 0o644)
		return nil, errors.New("sandbox failed: killed")
	}
	_, err := f.svc.Run(context.Background(), req("build"))
	if err == nil || !strings.Contains(err.Error(), "1 file(s) it had already changed were kept") {
		t.Fatalf("Run = %v", err)
	}
	if got := f.stored("site", "partial.txt"); got != "half" {
		t.Errorf("partial.txt in the store = %q", got)
	}
}

func TestOneJobPerProjectAndABoundedNumberOverall(t *testing.T) {
	f := newFixture(t, Config{Concurrency: 2, PerScope: 2})
	var perProject sync.Map
	var overlap atomic.Bool
	f.runner.run = func(_ context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
		if _, busy := perProject.LoadOrStore(spec.Workspace, true); busy {
			overlap.Store(true)
		}
		time.Sleep(30 * time.Millisecond)
		perProject.Delete(spec.Workspace)
		return &sandbox.Result{}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := req("true")
			r.Project = fmt.Sprintf("p%d", i%3)
			if _, err := f.svc.Run(context.Background(), r); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if overlap.Load() {
		t.Error("two jobs ran in one project's workspace at the same time")
	}
	if peak := f.runner.peak.Load(); peak != 2 {
		t.Errorf("peak concurrency = %d, want exactly the configured 2", peak)
	}
}

func TestAJobThatWaitsTooLongSaysWhatItWaitedFor(t *testing.T) {
	f := newFixture(t, Config{QueueTimeout: 50 * time.Millisecond})
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	f.runner.run = func(context.Context, sandbox.Spec) (*sandbox.Result, error) {
		started <- struct{}{}
		<-release
		return &sandbox.Result{}, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.svc.Run(context.Background(), req("long"))
		done <- err
	}()
	<-started
	_, err := f.svc.Run(context.Background(), req("second"))
	if err == nil || !strings.Contains(err.Error(), `another command on project "site" to finish`) {
		t.Errorf("Run = %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The slot is free again.
	f.runner.run = nil
	if _, err := f.svc.Run(context.Background(), req("third")); err != nil {
		t.Errorf("the queue did not recover: %v", err)
	}
}

func TestBackgroundJobReportsWhileRunningAndWhenDone(t *testing.T) {
	f := newFixture(t, Config{})
	f.svc.SetStore(context.Background(), f.rows, "inst-a")
	wrote := make(chan struct{})
	release := make(chan struct{})
	f.runner.run = func(_ context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
		spec.OnOutput("stdout", []byte("compiling…\n"))
		spec.OnOutput("stderr", []byte("warning\n"))
		close(wrote)
		<-release
		_ = os.WriteFile(filepath.Join(spec.Workspace, "bin"), []byte("x"), 0o755)
		return &sandbox.Result{ExitCode: 0, Duration: 2 * time.Second}, nil
	}
	finished := make(chan Job, 1)
	job, err := f.svc.Start(context.Background(), req("make all"), func(j Job) { finished <- j })
	if err != nil {
		t.Fatal(err)
	}
	if job.State != JobRunning || job.ID == "" || job.Instance != "inst-a" {
		t.Fatalf("started job = %+v", job)
	}
	if spec := waitSpec(t, f.runner); spec.Timeout != 2*time.Hour {
		t.Errorf("background timeout = %s, want the background ceiling", spec.Timeout)
	}
	<-wrote
	if f.svc.Running("agent|s1") != 1 || f.svc.Running("agent|other") != 0 {
		t.Error("Running does not count the session's job")
	}
	mid, err := f.svc.Status(context.Background(), "agent|s1", job.ID)
	if err != nil || mid.State != JobRunning || mid.Stdout != "compiling…\n" || mid.Stderr != "warning\n" {
		t.Errorf("status while running = %+v, %v", mid, err)
	}
	if _, err := f.svc.Status(context.Background(), "agent|other", job.ID); !errors.Is(err, errNoJob) {
		t.Errorf("another session could read the job: %v", err)
	}

	close(release)
	final := <-finished
	if final.State != JobFinished || final.DurationMS != 2000 || final.Changes == nil || len(final.Changes.Changed) != 1 {
		t.Errorf("final job = %+v", final)
	}
	// From the record now: the job is no longer live.
	after, err := f.svc.Status(context.Background(), "agent|s1", job.ID)
	if err != nil || after.State != JobFinished || after.Stdout != "compiling…\n" {
		t.Errorf("status after the end = %+v, %v", after, err)
	}
	if f.svc.Running("agent|s1") != 0 {
		t.Error("a finished job still counts as running")
	}
}

func waitSpec(t *testing.T, r *fakeRunner) sandbox.Spec {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		n := len(r.specs)
		r.mu.Unlock()
		if n > 0 {
			return r.last(t)
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the job never reached the runner")
	return sandbox.Spec{}
}

func TestBackgroundJobCanBeCancelledAndEndsWithItsSession(t *testing.T) {
	f := newFixture(t, Config{})
	f.runner.run = func(ctx context.Context, _ sandbox.Spec) (*sandbox.Result, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	finished := make(chan Job, 2)
	first, err := f.svc.Start(context.Background(), req("sleep"), func(j Job) { finished <- j })
	if err != nil {
		t.Fatal(err)
	}
	waitSpec(t, f.runner)
	got, err := f.svc.Cancel(context.Background(), "agent|s1", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != JobCancelled {
		t.Errorf("Cancel returned %+v, want the cancelled job", got)
	}
	if j := <-finished; j.State != JobCancelled || j.ID != first.ID {
		t.Errorf("cancelled job = %+v", j)
	}

	r := req("sleep")
	r.Project = "other"
	if _, err := f.svc.Start(context.Background(), r, func(j Job) { finished <- j }); err != nil {
		t.Fatal(err)
	}
	f.svc.CancelOwner("agent|s1")
	select {
	case j := <-finished:
		if j.State != JobCancelled {
			t.Errorf("job of an ended session = %+v", j)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a job outlived its session")
	}
}

func TestBackgroundJobRefusesAMistakeUpFrontAndBoundsASession(t *testing.T) {
	f := newFixture(t, Config{})
	r := req("true")
	r.Environment = "rust"
	if _, err := f.svc.Start(context.Background(), r, nil); err == nil || !strings.Contains(err.Error(), "unknown environment") {
		t.Errorf("Start = %v, want the mistake reported at once", err)
	}
	block := make(chan struct{})
	var jobs sync.WaitGroup
	// Release the jobs and wait for them to finish before the temporary
	// directory is removed: a job still writing its workspace back while the
	// directory goes makes the removal fail on Windows. Cleanups run last
	// registered first, so this one runs before the fixture's TempDir.
	t.Cleanup(func() {
		close(block)
		jobs.Wait()
	})
	f.runner.run = func(context.Context, sandbox.Spec) (*sandbox.Result, error) {
		<-block
		return &sandbox.Result{}, nil
	}
	for i := 0; i < maxPerOwner; i++ {
		r := req("true")
		r.Project = fmt.Sprintf("p%d", i)
		jobs.Add(1)
		if _, err := f.svc.Start(context.Background(), r, func(Job) { jobs.Done() }); err != nil {
			jobs.Done()
			t.Fatal(err)
		}
	}
	if _, err := f.svc.Start(context.Background(), req("true"), nil); err == nil || !strings.Contains(err.Error(), "background jobs running") {
		t.Errorf("Start past the limit = %v", err)
	}
}

func TestAJobWhoseInstanceDiedIsReportedLost(t *testing.T) {
	f := newFixture(t, Config{})
	f.svc.SetStore(context.Background(), f.rows, "inst-b")
	stale := Job{ID: "jdead", Owner: "agent|s1", State: JobRunning, Instance: "inst-a",
		StartedAt: time.Now().Add(-time.Hour).Unix(), Beat: time.Now().Add(-10 * time.Minute).Unix()}
	fresh := stale
	fresh.ID, fresh.Beat = "jalive", time.Now().Unix()
	for _, j := range []Job{stale, fresh} {
		raw, _ := json.Marshal(j)
		if err := f.rows.PutRow(context.Background(), jobRowPrefix+j.ID, string(raw), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.svc.Status(context.Background(), "agent|s1", "jdead")
	if err != nil || got.State != JobFailed || !strings.Contains(got.Error, "was lost") {
		t.Errorf("status of a job on a dead instance = %+v, %v", got, err)
	}
	got, err = f.svc.Status(context.Background(), "agent|s1", "jalive")
	if err != nil || got.State != JobRunning {
		t.Errorf("status of a job on a live peer = %+v, %v", got, err)
	}
	if _, err := f.svc.Cancel(context.Background(), "agent|s1", "jalive"); err == nil || !strings.Contains(err.Error(), "another instance (inst-a)") {
		t.Errorf("cancelling a peer's job gave %v", err)
	}
	if _, err := f.svc.Status(context.Background(), "agent|s1", "jnever"); !errors.Is(err, errNoJob) {
		t.Errorf("an unknown id gave %v", err)
	}
}

func TestTailKeepsTheEndAndStaysText(t *testing.T) {
	var tl tail
	tl.write([]byte(strings.Repeat("a", tailBytes)))
	tl.write([]byte("é-end"))
	got := tl.String()
	if len(got) > tailBytes || !strings.HasSuffix(got, "é-end") {
		t.Errorf("tail = …%q (%d bytes)", got[len(got)-10:], len(got))
	}
	tl = tail{}
	tl.write([]byte("x"))
	tl.write([]byte(strings.Repeat("€", tailBytes))) // cuts inside a character
	if got := tl.String(); strings.ContainsRune(got, '�') && !strings.HasPrefix(got, "€") {
		t.Errorf("tail starts with a broken character: %q", got[:8])
	}
}

type stubLocalNet struct {
	ingress int64
	egress  int64
}

func (s *stubLocalNet) NetNSPath() string            { return "" }
func (s *stubLocalNet) ResolvConf() string           { return "" }
func (s *stubLocalNet) NetworkStats() (int64, int64) { return s.ingress, s.egress }
func (s *stubLocalNet) Close() error                 { return nil }

func TestTenantPoliciesCapsAndUsageAccounting(t *testing.T) {
	ctx := context.Background()

	t.Run("task memory clamp and onUsage physical metrics", func(t *testing.T) {
		f := newFixture(t, Config{Limits: sandbox.Limits{MemoryBytes: 512 << 20, OutputBytes: 1 << 20}})
		var recorded []JobUsage
		f.svc.SetTenantPolicy(func(_ context.Context, userUUID, sc string) (TenantPolicy, error) {
			return TenantPolicy{
				TenantID:               "u1",
				MaxTaskMemoryBytes:     128 << 20,
				DailyBandwidthBytesCap: 10_000,
			}, nil
		})
		f.svc.SetUsageRecorder(func(u JobUsage) { recorded = append(recorded, u) })
		var gotBandwidthCap int64
		f.svc.SetNetFactory(func(maxTotal int64) (LocalNetHandle, error) {
			gotBandwidthCap = maxTotal
			return &stubLocalNet{ingress: 300, egress: 200}, nil
		})
		f.runner.run = func(_ context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{
				ExitCode:        0,
				Duration:        2 * time.Second,
				CPUTime:         45 * time.Millisecond,
				PeakMemoryBytes: 64 << 20,
			}, nil
		}

		res, err := f.svc.Run(ctx, Request{
			Owner:    "coder|s1",
			Scope:    scope,
			UserUUID: "u1",
			Command:  "echo ok",
			Profile:  Profile{Environment: "python", Project: "ws", Network: "public"},
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("Run failed: res=%+v err=%v", res, err)
		}
		if gotMem := f.runner.last(t).Limits.MemoryBytes; gotMem != 128<<20 {
			t.Fatalf("spec Limits.MemoryBytes = %d, want clamped %d", gotMem, 128<<20)
		}
		if gotBandwidthCap != 10_000 {
			t.Fatalf("netFactory maxTotal = %d, want 10000", gotBandwidthCap)
		}
		if len(recorded) != 1 {
			t.Fatalf("recorded len = %d, want 1", len(recorded))
		}
		u := recorded[0]
		if u.CPUTimeMS != 45 || u.WallTimeMS != 2000 || u.IngressBytes != 300 || u.EgressBytes != 200 || u.MemoryMBMS != 128*2000 {
			t.Fatalf("recorded JobUsage mismatch: %+v", u)
		}
	})

	t.Run("daily bandwidth and compute pre-flight caps", func(t *testing.T) {
		f := newFixture(t, Config{})
		policy := TenantPolicy{TenantID: "u1", DailyBandwidthBytesCap: 1000, UsedBandwidthBytes: 1000}
		f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) { return policy, nil })
		if _, err := f.svc.Run(ctx, Request{Owner: "coder|s1", Scope: scope, UserUUID: "u1", Command: "echo", Profile: Profile{Environment: "python", Project: "ws", Network: "public"}}); !errors.Is(err, ErrBandwidthCapExceeded) {
			t.Fatalf("expected ErrBandwidthCapExceeded, got %v", err)
		}

		policy = TenantPolicy{TenantID: "u1", DailyCPUTimeMSCap: 500, UsedCPUTimeMS: 500}
		if _, err := f.svc.Run(ctx, Request{Owner: "coder|s1", Scope: scope, UserUUID: "u1", Command: "echo", Profile: Profile{Environment: "python", Project: "ws"}}); !errors.Is(err, ErrComputeCapExceeded) {
			t.Fatalf("expected ErrComputeCapExceeded, got %v", err)
		}
	})

	t.Run("concurrent tenant memory ceiling", func(t *testing.T) {
		f := newFixture(t, Config{Concurrency: 4, PerScope: 4, QueueTimeout: 50 * time.Millisecond, Limits: sandbox.Limits{MemoryBytes: 128 << 20}})
		f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) {
			return TenantPolicy{TenantID: "u1", MaxMemoryBytes: 150 << 20}, nil
		})
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		f.runner.run = func(_ context.Context, _ sandbox.Spec) (*sandbox.Result, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return &sandbox.Result{}, nil
		}

		done1 := make(chan error, 1)
		go func() {
			_, err := f.svc.Run(ctx, Request{Owner: "coder|s1", Scope: scope, UserUUID: "u1", Command: "sleep 1", Profile: Profile{Environment: "python", Project: "ws1"}})
			done1 <- err
		}()
		<-started

		if _, err := f.svc.Run(ctx, Request{Owner: "coder|s2", Scope: scope, UserUUID: "u1", Command: "echo 2", Profile: Profile{Environment: "python", Project: "ws2"}}); !errors.Is(err, ErrTenantMemoryCeiling) {
			t.Fatalf("expected ErrTenantMemoryCeiling on concurrent 2nd job, got %v", err)
		}
		close(release)
		if err := <-done1; err != nil {
			t.Fatalf("first job err = %v", err)
		}
	})

	t.Run("remote sync vs background onRemoteDone and usage deduplication", func(t *testing.T) {
		f := newFixture(t, Config{Remote: true, Limits: sandbox.Limits{MemoryBytes: 256 << 20}})
		wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer wq.Close()
		f.svc.SetWorkerQueue(wq)

		var usageCalls atomic.Int32
		var bgDoneCalls atomic.Int32
		f.svc.SetUsageRecorder(func(JobUsage) { usageCalls.Add(1) })
		f.svc.SetRemoteDone(func(_ *workerqueue.JobRecord, _ Job) { bgDoneCalls.Add(1) })

		f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) {
			return TenantPolicy{TenantID: "u1", MaxMemoryBytes: 512 << 20, MaxTaskMemoryBytes: 128 << 20, DailyBandwidthBytesCap: 5000, UsedBandwidthBytes: 1000}, nil
		})

		syncID, err := f.svc.enqueueRemote(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "u1", Command: "echo sync",
			Profile: Profile{Environment: "python", Project: "ws"},
		}, plan{
			environment: "python", project: "ws", scope: scope, network: "public",
			limits: sandbox.Limits{MemoryBytes: 128 << 20}, maxBandwidthBytes: 4000,
			policy: TenantPolicy{TenantID: "u1", MaxMemoryBytes: 512 << 20},
		})
		if err != nil {
			t.Fatalf("enqueueRemote sync: %v", err)
		}
		recSync, _ := wq.Get(ctx, syncID)
		if recSync == nil || recSync.MaxBandwidthBytes != 4000 || recSync.Background {
			t.Fatalf("sync record mismatch: %+v", recSync)
		}
		_ = wq.Complete(ctx, workerqueue.CompleteRequest{
			JobID: syncID, WorkerID: "w1", Status: workerqueue.StatusCompleted, CPUMS: 20, WallTimeMS: 100, IngressBytes: 10, EgressBytes: 5,
		})
		if err := f.svc.HandleRemoteComplete(ctx, syncID); err != nil {
			t.Fatalf("HandleRemoteComplete sync: %v", err)
		}
		if usageCalls.Load() != 1 || bgDoneCalls.Load() != 0 {
			t.Fatalf("sync completion: usageCalls=%d bgDoneCalls=%d, want 1/0", usageCalls.Load(), bgDoneCalls.Load())
		}

		bgJob, err := f.svc.Start(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "u1", Command: "echo bg", Background: true,
			Profile: Profile{Environment: "python", Project: "ws"},
		}, nil)
		if err != nil {
			t.Fatalf("Start bg: %v", err)
		}
		_ = wq.Complete(ctx, workerqueue.CompleteRequest{
			JobID: bgJob.ID, WorkerID: "w1", Status: workerqueue.StatusCompleted, CPUMS: 30, WallTimeMS: 200,
		})
		if err := f.svc.HandleRemoteComplete(ctx, bgJob.ID); err != nil {
			t.Fatalf("HandleRemoteComplete bg: %v", err)
		}
		if err := f.svc.HandleRemoteComplete(ctx, bgJob.ID); err != nil {
			t.Fatalf("duplicate HandleRemoteComplete bg: %v", err)
		}
		if usageCalls.Load() != 2 || bgDoneCalls.Load() != 1 {
			t.Fatalf("bg completion: usageCalls=%d bgDoneCalls=%d, want 2/1", usageCalls.Load(), bgDoneCalls.Load())
		}
	})

	t.Run("per-tenant sandbox guardrails and remote queue wait timeout", func(t *testing.T) {
		f := newFixture(t, Config{Remote: true, Limits: sandbox.Limits{MemoryBytes: 512 << 20}})
		wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq-limits.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer wq.Close()
		f.svc.SetWorkerQueue(wq)

		f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) {
			return TenantPolicy{
				TenantID:           "u2",
				MaxTaskMemoryBytes: 4096 << 20,
				MaxJobTimeout:      2 * time.Minute,
				SyncQueueWait:      60 * time.Millisecond,
				MaxConcurrentJobs:  1,
				MaxQueuedJobs:      1,
				MaxJobCPUs:         2.0,
				MaxJobPIDs:         256,
				MaxJobTmpBytes:     512 << 20,
				MaxJobOutputBytes:  256 << 10,
				MaxWriteBackFiles:  2000,
				MaxWriteBackBytes:  256 << 20,
			}, nil
		})
		p, err := f.svc.plan(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "u2", Command: "echo ok",
			Timeout: 10 * time.Minute,
			Profile: Profile{Environment: "python", Project: "ws"},
		})
		if err != nil {
			t.Fatalf("plan failed: %v", err)
		}
		if p.timeout != 2*time.Minute || p.limits.MemoryBytes != 4096<<20 || p.limits.PIDs != 256 || p.limits.CPUs != 2.0 {
			t.Fatalf("plan guardrails mismatch: %+v", p)
		}
		if _, err := f.svc.Run(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "u2", Command: "echo wait",
			Profile: Profile{Environment: "python", Project: "ws"},
		}); err == nil || !strings.Contains(err.Error(), "timed out waiting for a remote sandbox slot") {
			t.Fatalf("expected queue wait timeout error, got %v", err)
		}
	})

	t.Run("tenant worker labels and allowed environments with tiered workerqueue claiming", func(t *testing.T) {
		f := newFixture(t, Config{Remote: true})
		wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq-tiers.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer wq.Close()
		f.svc.SetWorkerQueue(wq)

		currentTier := "tier:low"
		f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) {
			return TenantPolicy{
				TenantID:            "cell:u_tier",
				WorkerLabels:        []string{currentTier},
				AllowedEnvironments: []string{"python"},
			}, nil
		})

		// Disallowed environment in call options is rejected.
		if _, err := f.svc.plan(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_tier", Command: "echo nope",
			Environment: "node",
			Profile:     Profile{Environment: "python", Project: "ws", Labels: []string{"kvm"}},
		}); err == nil || !strings.Contains(err.Error(), "not allowed for this tenant") {
			t.Fatalf("expected disallowed environment error, got %v", err)
		}

		// Enqueue low-tier job: profile label "kvm" + tenant label "tier:low" unioned.
		jobLowID, err := f.svc.enqueueRemote(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_tier", Command: "echo low",
			Profile: Profile{Environment: "python", Project: "ws", Labels: []string{"kvm"}},
		}, func() plan {
			p, perr := f.svc.plan(ctx, Request{
				Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_tier", Command: "echo low",
				Profile: Profile{Environment: "python", Project: "ws", Labels: []string{"kvm"}},
			})
			if perr != nil {
				t.Fatal(perr)
			}
			return p
		}())
		if err != nil {
			t.Fatalf("enqueueRemote low: %v", err)
		}

		// High-tier worker must NOT claim low-tier job.
		if claimed, err := wq.Poll(ctx, workerqueue.PollRequest{
			WorkerID: "w-high", Name: "high", Labels: []string{"tier:high", "kvm"}, Provider: "microsandbox", Concurrency: 4,
		}); err != nil || claimed != nil {
			t.Fatalf("expected high-tier worker to skip low-tier job, got (%+v, %v)", claimed, err)
		}

		// Low-tier worker claims low-tier job.
		claimedLow, err := wq.Poll(ctx, workerqueue.PollRequest{
			WorkerID: "w-low", Name: "low", Labels: []string{"tier:low", "kvm"}, Provider: "microsandbox", Concurrency: 4,
		})
		if err != nil || claimedLow == nil || claimedLow.ID != jobLowID {
			t.Fatalf("expected low-tier worker to claim %s, got (%+v, %v)", jobLowID, claimedLow, err)
		}
		if err := wq.Complete(ctx, workerqueue.CompleteRequest{
			JobID:    jobLowID,
			WorkerID: "w-low",
			Status:   workerqueue.StatusCompleted,
		}); err != nil {
			t.Fatalf("Complete low: %v", err)
		}

		// Simulate live tier upgrade to tier:high.
		currentTier = "tier:high"
		pHigh, err := f.svc.plan(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_tier", Command: "echo high",
			Profile: Profile{Environment: "python", Project: "ws", Labels: []string{"kvm"}},
		})
		if err != nil {
			t.Fatalf("plan high: %v", err)
		}
		jobHighID, err := f.svc.enqueueRemote(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_tier", Command: "echo high",
			Profile: Profile{Environment: "python", Project: "ws", Labels: []string{"kvm"}},
		}, pHigh)
		if err != nil {
			t.Fatalf("enqueueRemote high: %v", err)
		}

		// Low-tier worker must NOT claim high-tier job.
		if claimed, err := wq.Poll(ctx, workerqueue.PollRequest{
			WorkerID: "w-low", Name: "low", Labels: []string{"tier:low", "kvm"}, Provider: "microsandbox", Concurrency: 4,
		}); err != nil || claimed != nil {
			t.Fatalf("expected low-tier worker to skip high-tier job, got (%+v, %v)", claimed, err)
		}

		// High-tier worker claims high-tier job.
		claimedHigh, err := wq.Poll(ctx, workerqueue.PollRequest{
			WorkerID: "w-high", Name: "high", Labels: []string{"tier:high", "kvm"}, Provider: "microsandbox", Concurrency: 4,
		})
		if err != nil || claimedHigh == nil || claimedHigh.ID != jobHighID {
			t.Fatalf("expected high-tier worker to claim %s, got (%+v, %v)", jobHighID, claimedHigh, err)
		}
		if err := wq.Complete(ctx, workerqueue.CompleteRequest{
			JobID:    jobHighID,
			WorkerID: "w-high",
			Status:   workerqueue.StatusCompleted,
		}); err != nil {
			t.Fatalf("Complete high: %v", err)
		}

		// Manifest .sandclave/shell.yaml cannot escape AllowedEnvironments.
		if _, err := f.fm.Put(ctx, scope, "ws", ManifestPath, strings.NewReader("environment: node\n"), "text/yaml"); err != nil {
			t.Fatalf("Put manifest: %v", err)
		}
		if _, err := f.svc.plan(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_tier", Command: "echo escape",
			Profile: Profile{Environment: "python", Project: "ws"},
		}); err == nil || !strings.Contains(err.Error(), "not allowed for this tenant") {
			t.Fatalf("expected manifest environment escape to be rejected, got %v", err)
		}
		if err := f.fm.Delete(ctx, scope, "ws", ManifestPath); err != nil {
			t.Fatalf("Delete manifest: %v", err)
		}

		// Backwards compatibility: unlabeled tenant + unlabeled profile is claimed by an unlabeled worker.
		f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) {
			return TenantPolicy{TenantID: "cell:u_unlabeled"}, nil
		})
		pUnlabeled, err := f.svc.plan(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_unlabeled", Command: "echo plain",
			Profile: Profile{Environment: "python", Project: "ws"},
		})
		if err != nil {
			t.Fatalf("plan unlabeled: %v", err)
		}
		jobUnlabeledID, err := f.svc.enqueueRemote(ctx, Request{
			Owner: "coder|s1", Scope: scope, UserUUID: "cell:u_unlabeled", Command: "echo plain",
			Profile: Profile{Environment: "python", Project: "ws"},
		}, pUnlabeled)
		if err != nil {
			t.Fatalf("enqueueRemote unlabeled: %v", err)
		}
		claimedUnlabeled, err := wq.Poll(ctx, workerqueue.PollRequest{
			WorkerID: "w-plain", Name: "plain", Provider: "microsandbox", Concurrency: 4,
		})
		if err != nil || claimedUnlabeled == nil || claimedUnlabeled.ID != jobUnlabeledID {
			t.Fatalf("expected unlabeled worker to claim %s, got (%+v, %v)", jobUnlabeledID, claimedUnlabeled, err)
		}
	})
}

func TestBrowserWorkerJobsExemptFromComputeCapsAndUsageBilling(t *testing.T) {
	ctx := context.Background()
	scope := "agent:coder"

	f := newFixture(t, Config{Remote: true})
	wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq-browser-exempt.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()
	f.svc.SetWorkerQueue(wq)

	var usageRecorded []JobUsage
	f.svc.SetUsageRecorder(func(u JobUsage) {
		usageRecorded = append(usageRecorded, u)
	})

	var tenantLabels []string
	var usedCPUMS int64 = 6_000
	var usedMemMBMS int64 = 120 * 60_000
	f.svc.SetTenantPolicy(func(context.Context, string, string) (TenantPolicy, error) {
		return TenantPolicy{
			TenantID:            "cell:demo-1",
			WorkerLabels:        tenantLabels,
			DailyCPUTimeMSCap:   5_000,
			UsedCPUTimeMS:       usedCPUMS,
			DailyMemoryMBMinCap: 100,
			UsedMemoryMBMS:      usedMemMBMS,
		}, nil
	})

	// 1. Profile label "unkernel" is exempt from compute caps and usage billing.
	pUnkernel, err := f.svc.plan(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "uname -a",
		Profile: Profile{Environment: "python", Project: "ws", Labels: []string{"unkernel"}},
	})
	if err != nil {
		t.Fatalf("expected unkernel job to bypass compute cap, got %v", err)
	}
	job1, err := f.svc.enqueueRemote(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "uname -a",
		Profile: Profile{Environment: "python", Project: "ws", Labels: []string{"unkernel"}},
	}, pUnkernel)
	if err != nil {
		t.Fatalf("enqueueRemote unkernel: %v", err)
	}
	claimed1, err := wq.Poll(ctx, workerqueue.PollRequest{
		WorkerID: "bw-1", Name: "bw-1", Labels: []string{"unkernel"}, Provider: "unkernel-browser", Concurrency: 1,
	})
	if err != nil || claimed1 == nil || claimed1.ID != job1 {
		t.Fatalf("Poll unkernel: got (%+v, %v)", claimed1, err)
	}
	if err := wq.Complete(ctx, workerqueue.CompleteRequest{
		JobID: job1, WorkerID: "bw-1", Status: workerqueue.StatusCompleted, CPUMS: 1234, WallTimeMS: 1234,
	}); err != nil {
		t.Fatalf("Complete unkernel: %v", err)
	}
	rec1, err := wq.Get(ctx, job1)
	if err != nil || rec1 == nil {
		t.Fatalf("wq.Get unkernel: %v", err)
	}
	if _, _, err := f.svc.CommitRemote(ctx, rec1); err != nil {
		t.Fatalf("CommitRemote unkernel: %v", err)
	}
	if len(usageRecorded) != 0 {
		t.Fatalf("expected 0 usage recordings for unkernel job, got %d (%+v)", len(usageRecorded), usageRecorded)
	}

	// 2. Tenant label "browser:demo-1" is also exempt from compute caps and usage billing.
	tenantLabels = []string{"browser:demo-1"}
	pBrowserCell, err := f.svc.plan(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "echo ok",
		Profile: Profile{Environment: "python", Project: "ws"},
	})
	if err != nil {
		t.Fatalf("expected browser:<cell> job to bypass compute cap, got %v", err)
	}
	job2, err := f.svc.enqueueRemote(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "echo ok",
		Profile: Profile{Environment: "python", Project: "ws"},
	}, pBrowserCell)
	if err != nil {
		t.Fatalf("enqueueRemote browser:<cell>: %v", err)
	}
	claimed2, err := wq.Poll(ctx, workerqueue.PollRequest{
		WorkerID: "bw-1", Name: "bw-1", Labels: []string{"browser:demo-1"}, Provider: "unkernel-browser", Concurrency: 1,
	})
	if err != nil || claimed2 == nil || claimed2.ID != job2 {
		t.Fatalf("Poll browser:<cell>: got (%+v, %v)", claimed2, err)
	}
	if err := wq.Complete(ctx, workerqueue.CompleteRequest{
		JobID: job2, WorkerID: "bw-1", Status: workerqueue.StatusCompleted, CPUMS: 999, WallTimeMS: 999,
	}); err != nil {
		t.Fatalf("Complete browser:<cell>: %v", err)
	}
	rec2, err := wq.Get(ctx, job2)
	if err != nil || rec2 == nil {
		t.Fatalf("wq.Get browser:<cell>: %v", err)
	}
	if _, _, err := f.svc.CommitRemote(ctx, rec2); err != nil {
		t.Fatalf("CommitRemote browser:<cell>: %v", err)
	}
	if len(usageRecorded) != 0 {
		t.Fatalf("expected 0 usage recordings for browser:<cell> job, got %d", len(usageRecorded))
	}

	// 3. Standard remote job (no unkernel/browser:* label) still enforces compute cap and records usage.
	tenantLabels = nil
	if _, err := f.svc.plan(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "echo blocked",
		Profile: Profile{Environment: "python", Project: "ws"},
	}); !errors.Is(err, ErrComputeCapExceeded) {
		t.Fatalf("expected ErrComputeCapExceeded for standard remote job, got %v", err)
	}

	usedCPUMS = 0
	usedMemMBMS = 0
	pStd, err := f.svc.plan(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "echo billed",
		Profile: Profile{Environment: "python", Project: "ws"},
	})
	if err != nil {
		t.Fatalf("plan standard under cap: %v", err)
	}
	job3, err := f.svc.enqueueRemote(ctx, Request{
		Owner: "coder|s1", Scope: scope, UserUUID: "cell:demo-1", Command: "echo billed",
		Profile: Profile{Environment: "python", Project: "ws"},
	}, pStd)
	if err != nil {
		t.Fatalf("enqueueRemote standard: %v", err)
	}
	claimed3, err := wq.Poll(ctx, workerqueue.PollRequest{
		WorkerID: "w-gvisor", Name: "w-gvisor", Provider: "gvisor", Concurrency: 1,
	})
	if err != nil || claimed3 == nil || claimed3.ID != job3 {
		t.Fatalf("Poll standard: got (%+v, %v)", claimed3, err)
	}
	if err := wq.Complete(ctx, workerqueue.CompleteRequest{
		JobID: job3, WorkerID: "w-gvisor", Status: workerqueue.StatusCompleted, CPUMS: 321, WallTimeMS: 500,
	}); err != nil {
		t.Fatalf("Complete standard: %v", err)
	}
	rec3, err := wq.Get(ctx, job3)
	if err != nil || rec3 == nil {
		t.Fatalf("wq.Get standard: %v", err)
	}
	if _, _, err := f.svc.CommitRemote(ctx, rec3); err != nil {
		t.Fatalf("CommitRemote standard: %v", err)
	}
	if len(usageRecorded) != 1 || usageRecorded[0].CPUTimeMS != 321 {
		t.Fatalf("expected 1 usage recording with CPUTimeMS=321 for standard remote job, got %+v", usageRecorded)
	}
}
