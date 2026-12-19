package sandbox

import (
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

func TestMicrosandboxRefusesEgressTransport(t *testing.T) {
	for _, eg := range []netguard.EgressConfig{
		{ProxyURL: "http://proxy.internal:3128"},
		{Interface: "eth0"},
		{LocalAddr: "203.0.113.10"},
	} {
		pol := &NetworkPolicy{Guard: netguard.Policy{Egress: eg}}
		if _, err := translateNetPolicyToMSBArgs(pol, nil); err == nil || !strings.Contains(err.Error(), "microsandbox") {
			t.Fatalf("expected microsandbox to refuse egress %+v, got: %v", eg, err)
		}
	}
}
