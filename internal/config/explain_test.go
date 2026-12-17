package config

import "testing"

func TestResolvedLimitsPreserveDisabled(t *testing.T) {
	var r Runtime
	const capKey = "runtime.limits.ephemeral_per_tenant"
	const idleKey = "runtime.sessions.idle_unload"
	initial := r.EffectiveLimits()
	if initial[capKey].Value != 16 || initial[idleKey].Value != "30m0s" || initial[capKey].Source != "default" {
		t.Fatal(initial)
	}
	zero := 0
	r.Limits.EphemeralPerTenant = &zero
	r.Sessions.IdleUnload = "0s"
	explicit := r.EffectiveLimits()
	if explicit[capKey].Value != 0 || explicit[idleKey].Value != "0s" || explicit[capKey].Source != "configured" {
		t.Fatal(explicit)
	}
}

func TestVirtualCellCeiling(t *testing.T) {
	for _, name := range []string{"channel.push", "net.ssh", "net.mail", "users", "os.env"} {
		if CellCapabilityAllowed(name, true) {
			t.Errorf("offered host-only grant %s", name)
		}
	}
	if CellCapabilityAllowed("shell.exec", false) || !CellCapabilityAllowed("shell.exec", true) || !CellCapabilityAllowed("scheduler", false) {
		t.Fatal("incorrect cell capability ceiling")
	}
}
