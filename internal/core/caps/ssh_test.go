package caps

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/drivers/shell"
)

func TestSSHHostOverrideAndACLEnforcement(t *testing.T) {
	mgr := shell.NewManager([]shell.ShellProvider{shell.NewSSHProvider(discardLogger())}, nil)
	front := &shellops.Front{SSH: mgr}

	// 1. Bound SSH profile with allow_host_override: false refuses op.Host override.
	ctx := session.WithOwner(context.Background(), "coder|s1")
	ctx = session.WithSSH(ctx, map[string]any{
		"host":                "10.0.1.5:22",
		"user":                "ops",
		"password":            "pw",
		"allow_host_override": false,
	})
	h := SSHHandlersWithPolicy(front, "coder", netguard.Policy{})
	resp, ok := h["ssh.spawn"](ctx, session.Op{
		Owner: "coder|s1",
		Host:  "127.0.0.1:22",
	})
	if ok || !strings.Contains(resp, "host override is disabled") {
		t.Fatalf("expected host override refusal, got (%v, %s)", ok, resp)
	}

	// 2. Operator-configured private host receives surgical exemption when no DenyCIDR/Default:deny blocks it.
	pol, err := sshDialPolicy(netguard.Policy{}, "10.0.1.5:22", true)
	if err != nil {
		t.Fatalf("expected bound profile host 10.0.1.5:22 to be exempted cleanly: %v", err)
	}
	if err := pol.Check(netip.MustParseAddr("10.0.1.5")); err != nil {
		t.Fatalf("exempted bound IP must pass Check: %v", err)
	}

	// 3. Explicit DenyCIDR still blocks even bound profile host.
	denyPol := netguard.Policy{
		DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("169.254.169.254/32")},
	}
	if _, err := sshDialPolicy(denyPol, "169.254.169.254:22", true); err == nil {
		t.Fatal("DenyCIDRs must block even bound profile host")
	}

	// 4. Loop-supplied arbitrary private host (allow_host_override: true) is blocked by default policy.
	if _, err := sshDialPolicy(netguard.Policy{}, "127.0.0.1:22", false); err == nil {
		t.Fatal("non-profile private host must be blocked by netguard")
	}
}
