package shelljobs

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func testServiceWithFiles(t *testing.T, envs map[string]sandbox.EnvSpec, runner sandbox.Runner) (*Service, *files.Manager) {
	t.Helper()
	st, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "files.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	blobs, err := media.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fm := files.New(blobs, st, time.Hour, 1<<20, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if envs == nil {
		envs = map[string]sandbox.EnvSpec{
			"slim": {Rootfs: t.TempDir(), Packages: []string{"git"}},
		}
	}
	svc := New(Config{}, runner, sandbox.NewEnvs(t.TempDir(), envs, nil),
		workspace.New(t.TempDir(), fm, nil), fm, nil)
	return svc, fm
}

func TestManagePackagesManifestAndPolicy(t *testing.T) {
	runner := &fakeRunner{}
	svc, fm := testServiceWithFiles(t, nil, runner)
	svc.SetPackagePolicy(10, []string{"git", "jq", "ffmpeg", "openssl", "python3", "python3Packages.*"}, []string{"python3Packages.evil"})
	ctx := context.Background()

	// Seed an existing .sandclave/shell.yaml with custom env/ignore to verify preservation.
	seed := "environment: slim\nworkdir: src\nignore:\n  - dist/\nenv:\n  FOO: bar\n"
	if _, err := fm.Put(ctx, "agent:bot", "workspace", ManifestPath, strings.NewReader(seed), "application/yaml"); err != nil {
		t.Fatal(err)
	}

	// Add with translate_apt=true maps libssl-dev -> openssl.
	res, err := svc.ManagePackages(ctx, PackagesRequest{
		Scope:        "agent:bot",
		Owner:        "bot|s1",
		Agent:        "bot",
		Action:       "add",
		Packages:     []string{"jq", "libssl-dev"},
		TranslateApt: true,
	})
	if err != nil {
		t.Fatalf("add packages: %v", err)
	}
	if len(res.Translated) != 1 || res.Translated["libssl-dev"][0] != "openssl" {
		t.Fatalf("unexpected translation: %v", res.Translated)
	}
	if got := strings.Join(res.Packages, ","); got != "jq,openssl" {
		t.Fatalf("manifest packages = %q, want jq,openssl", got)
	}
	if got := strings.Join(res.EffectivePackages, ","); got != "git,jq,openssl" {
		t.Fatalf("effective packages = %q, want git,jq,openssl", got)
	}

	// Existing manifest fields must still be intact.
	man, err := svc.manifest(ctx, "agent:bot", "workspace")
	if err != nil {
		t.Fatal(err)
	}
	if man.WorkDir != "src" || man.Env["FOO"] != "bar" || len(man.Ignore) != 1 || man.Ignore[0] != "dist/" {
		t.Fatalf("manifest fields clobbered: %+v", man)
	}

	// Policy denial must reject without mutating manifest.
	if _, err := svc.ManagePackages(ctx, PackagesRequest{
		Scope:    "agent:bot",
		Owner:    "bot|s1",
		Agent:    "bot",
		Action:   "add",
		Packages: []string{"python3Packages.evil"},
	}); err == nil {
		t.Fatal("expected deny policy error")
	}

	// Verify=true failure must not persist the requested package.
	svc.SetNixEngine(nil) // triggers unavailable error during verify
	if _, err := svc.ManagePackages(ctx, PackagesRequest{
		Scope:    "agent:bot",
		Owner:    "bot|s1",
		Agent:    "bot",
		Action:   "add",
		Packages: []string{"ffmpeg"},
		Verify:   true,
	}); err == nil {
		t.Fatal("expected verify failure when nix engine is unset")
	}
	listed, err := svc.ManagePackages(ctx, PackagesRequest{
		Scope:  "agent:bot",
		Owner:  "bot|s1",
		Agent:  "bot",
		Action: "list",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(listed.Packages, ","); got != "jq,openssl" {
		t.Fatalf("failed verify mutated manifest: %q", got)
	}

	// Remove & clear.
	rem, err := svc.ManagePackages(ctx, PackagesRequest{
		Scope:    "agent:bot",
		Owner:    "bot|s1",
		Agent:    "bot",
		Action:   "remove",
		Packages: []string{"jq"},
	})
	if err != nil || strings.Join(rem.Packages, ",") != "openssl" {
		t.Fatalf("remove = (%+v, %v)", rem, err)
	}
	clr, err := svc.ManagePackages(ctx, PackagesRequest{
		Scope:  "agent:bot",
		Owner:  "bot|s1",
		Agent:  "bot",
		Action: "clear",
	})
	if err != nil || len(clr.Packages) != 0 {
		t.Fatalf("clear = (%+v, %v)", clr, err)
	}
}

func TestRemoteEnqueueIncludesMergedPackages(t *testing.T) {
	svc, _ := testServiceWithFiles(t, map[string]sandbox.EnvSpec{
		"slim": {Rootfs: "/srv/envs/debian-fhs", Packages: []string{"git"}},
	}, &fakeRunner{})
	wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()
	svc.cfg.Remote = true
	svc.SetWorkerQueue(wq)

	p, err := svc.plan(context.Background(), Request{
		Scope:       "agent:bot",
		Owner:       "bot|s1",
		Command:     "jq --version",
		Profile:     Profile{Environment: "slim", Packages: []string{"curl"}},
		Packages:    []string{"jq"},
	})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	id, err := svc.enqueueRemote(context.Background(), Request{
		Scope:   "agent:bot",
		Owner:   "bot|s1",
		Command: "jq --version",
		Profile: Profile{Environment: "slim"},
	}, p)
	if err != nil {
		t.Fatalf("enqueueRemote: %v", err)
	}
	rec, err := wq.Get(context.Background(), id)
	if err != nil || rec == nil {
		t.Fatalf("wq.Get: %v", err)
	}
	if got := strings.Join(rec.Packages, ","); got != "curl,git,jq" {
		t.Fatalf("rec.Packages = %q, want curl,git,jq", got)
	}
}
