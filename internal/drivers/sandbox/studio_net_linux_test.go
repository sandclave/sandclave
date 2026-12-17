package sandbox_test

import (
	"os"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/worker"
	"github.com/sandclave/sandclave/internal/worker/netstack"
)

// Run by the release gate as an ordinary user. This requires no internet
// access. A connection to the private gateway must reach the policy router
// and be rejected there, even on hosts that deny userns to the Studio process.
func TestRunStudioGuestNetwork(t *testing.T) {
	helper := os.Getenv("SANDCLAVE_TEST_GUEST_LINK")
	if helper == "" {
		t.Skip("set SANDCLAVE_TEST_GUEST_LINK to a static studio-net executable")
	}
	r := sandbox.NewRunsc(os.Getenv("SANDCLAVE_RUNSC"), t.TempDir(), nil)
	r.RequireLimits = true
	r.StudioNetworkHelper = helper
	n, err := worker.NewStudioJobNetwork(netstack.Policy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	link, ok := n.(interface{ GuestLink() *os.File })
	if !ok || n.NetNSPath() != "" {
		t.Fatal("expected a rootless packet link")
	}
	spec := sandbox.Spec{
		ID: "studio-net", Workspace: t.TempDir(), Rootfs: os.Getenv("SANDCLAVE_SANDBOX_ROOTFS"),
		Network: "public", GuestLink: link.GuestLink(), ResolvConf: n.ResolvConf(),
		Env:    map[string]string{"CHECK": "a=b c", "GOMAXPROCS": "1"},
		Limits: sandbox.Limits{MemoryBytes: 128 << 20, PIDs: 64}, Timeout: 15 * time.Second,
		Command: `set -eu
			test "$CHECK" = "a=b c"
			test "$GOMAXPROCS" = 1
			test ! -e /proc/$$/fd/3
			for status in /proc/1/status /proc/$$/status; do
				test "$(grep -Ec '^Cap(Inh|Prm|Eff|Bnd|Amb):[[:space:]]+0+$' "$status")" = 5
				grep -q '^NoNewPrivs:[[:space:]]*1$' "$status"
			done
			if nc -w 2 10.200.0.1 80 </dev/null; then exit 1; fi
			printf filtered
			exit 23`,
	}
	res, err := r.Run(t.Context(), spec)
	if err != nil || res.ExitCode != 23 || res.Stdout != "filtered" || n.Stats().BlockedConns == 0 {
		t.Fatalf("guest result %+v, err %v, stats %+v", res, err, n.Stats())
	}
}
