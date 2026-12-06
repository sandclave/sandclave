//go:build linux

package worker

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/worker/netstack"
)

func TestLinuxJobNetworkLifecycle(t *testing.T) {
	handle, err := NewJobNetwork(netstack.Policy{}, nil)
	if errors.Is(err, ErrNetNSUnavailable) {
		t.Skipf("skipping netns lifecycle test in this environment: %v", err)
	}
	if err != nil {
		t.Fatalf("NewJobNetwork: %v", err)
	}

	if _, err := os.Stat(handle.NetNSPath()); err != nil {
		_ = handle.Close()
		t.Fatalf("stat NetNSPath %q: %v", handle.NetNSPath(), err)
	}
	resolvPath := handle.ResolvConf()
	raw, err := os.ReadFile(resolvPath)
	if err != nil {
		_ = handle.Close()
		t.Fatalf("read ResolvConf %q: %v", resolvPath, err)
	}
	if !strings.Contains(string(raw), "nameserver "+netstack.GatewayIPv4) {
		_ = handle.Close()
		t.Fatalf("ResolvConf = %q, want nameserver %s", string(raw), netstack.GatewayIPv4)
	}

	if err := handle.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(resolvPath); !os.IsNotExist(err) {
		t.Fatalf("expected ResolvConf %q to be removed on Close, stat err = %v", resolvPath, err)
	}
}
