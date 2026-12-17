package config

import (
	"slices"
	"strings"
)

// Setting is an allowlisted, non-secret resolved value. Source describes
// defaulting, not a file location (config may span multiple documents).
type Setting struct {
	Value  any    `json:"value"`
	Source string `json:"source"`
	Unit   string `json:"unit,omitempty"`
}

func setting(value any, defaulted bool, unit string) Setting {
	source := "configured"
	if defaulted {
		source = "default"
	}
	return Setting{Value: value, Source: source, Unit: unit}
}

func (r Runtime) EffectiveLimits() map[string]Setting {
	l := r.Limits
	return map[string]Setting{
		"runtime.limits.sessions_per_tenant":  {Value: l.SessionsPerTenant, Source: "resolved", Unit: "sessions"},
		"runtime.limits.egress_per_minute":    {Value: l.EgressPerMinute, Source: "resolved", Unit: "ops/min"},
		"runtime.limits.ephemeral_per_tenant": setting(r.EphemeralCap(), l.EphemeralPerTenant == nil, "sessions"),
		"runtime.sessions.idle_unload":        setting(r.IdleUnload().String(), strings.TrimSpace(r.Sessions.IdleUnload) == "", ""),
	}
}

func (a Agent) EffectiveSettings() map[string]Setting {
	caps := slices.Clone(a.Capabilities)
	if len(caps) == 0 {
		caps = slices.Clone(DefaultCapabilities)
	}
	slices.Sort(caps)
	history := a.HistoryBudget
	if history <= 0 {
		history = 6000
	}
	return map[string]Setting{
		"model":          setting(a.Model, a.Model == "", ""),
		"history_budget": setting(history, a.HistoryBudget <= 0, "tokens"),
		"capabilities":   setting(slices.Compact(caps), len(a.Capabilities) == 0, ""),
		"shell":          setting(a.Shell, a.Shell == "", ""),
		"persistent":     {Value: a.Persistent, Source: "resolved"},
	}
}
