package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/workerapi"
)

func TestRunSandboxAppliesShimsAndDefaultRootfs(t *testing.T) {
	defaultRootfs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(defaultRootfs, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultRootfs, "usr", "bin", "apt-get"), []byte("real"), 0o755); err != nil {
		t.Fatal(err)
	}

	var gotReq ExecRequest
	ag, err := New(Config{
		ServerURL:     "http://127.0.0.1:1",
		Token:         "afw_test",
		Provider:      "gvisor",
		CacheDir:      filepath.Join(t.TempDir(), "cache"),
		ScratchDir:    filepath.Join(t.TempDir(), "scratch"),
		DefaultRootfs: defaultRootfs,
		Runner: func(_ context.Context, req ExecRequest) (*sandbox.Result, error) {
			gotReq = req
			return &sandbox.Result{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	wsDir := t.TempDir()
	res, _, err := ag.runSandbox(context.Background(), workerapi.JobPayload{
		ID:        "job-1",
		Command:   "apt-get update",
		TimeoutMS: 5000,
	}, wsDir, nil)
	if err != nil {
		t.Fatalf("runSandbox: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d", res.ExitCode)
	}
	if gotReq.Rootfs != defaultRootfs {
		t.Fatalf("Rootfs = %q, want %q", gotReq.Rootfs, defaultRootfs)
	}
	if !strings.HasPrefix(gotReq.Job.Env["PATH"], nixpkg.SandboxShimsMount+":") {
		t.Fatalf("PATH = %q, want shims prefix %q", gotReq.Job.Env["PATH"], nixpkg.SandboxShimsMount)
	}
	dests := map[string]bool{}
	for _, b := range gotReq.Binds {
		dests[b.Dest] = true
	}
	if !dests[nixpkg.SandboxShimsMount] || !dests["/usr/bin/apt-get"] {
		t.Fatalf("missing expected shim binds: %+v", gotReq.Binds)
	}
}
