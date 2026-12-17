package sandbox_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

// Exercise the pinned native firewall and both desktop mount formats on a
// virtualization-capable test host. No image registry credentials are needed.
func TestStudioMicrosandbox(t *testing.T) {
	bin, image := os.Getenv("SANDCLAVE_TEST_MSB"), os.Getenv("SANDCLAVE_TEST_MSB_IMAGE")
	if bin == "" || image == "" {
		t.Skip("set SANDCLAVE_TEST_MSB and SANDCLAVE_TEST_MSB_IMAGE for a live sandbox and HTTPS test")
	}
	runner := sandbox.NewMicrosandbox(bin, t.TempDir(), nil)
	t.Cleanup(runner.UseBundledImage(config.StudioAlpine, image))
	for _, disk := range []bool{false, true} {
		spec := sandbox.Spec{ID: "studio", Workspace: t.TempDir(), Image: config.StudioAlpine, Network: "public",
			NetPolicy: &sandbox.NetworkPolicy{}, Timeout: time.Minute, Limits: sandbox.Limits{PIDs: 512, MemoryBytes: 1 << 30},
			Command: "command -v apt-get && wget -T 10 -qO- https://example.com | head -c 256"}
		if disk {
			path, err := nixpkg.BuildShimsEROFS(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			nixpkg.ApplyShimsImageToSpec(&spec, path)
		} else {
			path, err := nixpkg.EnsureShims(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			nixpkg.ApplyShimsToSpec(&spec, path, "microsandbox")
		}
		res, err := runner.Run(t.Context(), spec)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "Example Domain") {
			t.Fatalf("disk mount %v: %v, %+v", disk, err, res)
		}
		spec.NetPolicy.Guard.DenyPorts = []uint16{443}
		spec.Command = "if wget -T 3 -qO- https://example.com >/dev/null; then exit 1; fi; echo blocked"
		res, err = runner.Run(t.Context(), spec)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "blocked") {
			t.Fatalf("denied port accessible or sandbox failed: %v, %+v", err, res)
		}
	}
}
