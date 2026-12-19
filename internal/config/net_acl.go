package config

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

// NetEgressConfig configures how outbound connections leave the host (bound
// interface, source IP, and/or mandatory upstream proxy) with optional opt-out.
type NetEgressConfig struct {
	Mode        string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	Interface   string   `yaml:"interface,omitempty" json:"interface,omitempty"`
	LocalAddr   string   `yaml:"local_addr,omitempty" json:"local_addr,omitempty"`
	Proxy       string   `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	ProxyDNS    *bool    `yaml:"proxy_dns,omitempty" json:"proxy_dns,omitempty"`
	BypassHosts []string `yaml:"bypass_hosts,omitempty" json:"bypass_hosts,omitempty"`
	DNSServers  []string `yaml:"dns_servers,omitempty" json:"dns_servers,omitempty"`
	AllowOptOut *bool    `yaml:"allow_opt_out,omitempty" json:"allow_opt_out,omitempty"`
}

// IsZero reports whether no egress transport or opt-out setting is present.
func (e *NetEgressConfig) IsZero() bool {
	if e == nil {
		return true
	}
	return strings.TrimSpace(e.Mode) == "" &&
		strings.TrimSpace(e.Interface) == "" &&
		strings.TrimSpace(e.LocalAddr) == "" &&
		strings.TrimSpace(e.Proxy) == "" &&
		e.ProxyDNS == nil &&
		len(e.BypassHosts) == 0 &&
		len(e.DNSServers) == 0 &&
		e.AllowOptOut == nil
}

// HasTransportFields reports whether any transport binding or proxy field is set.
func (e *NetEgressConfig) HasTransportFields() bool {
	if e == nil {
		return false
	}
	return strings.TrimSpace(e.Interface) != "" ||
		strings.TrimSpace(e.LocalAddr) != "" ||
		strings.TrimSpace(e.Proxy) != "" ||
		e.ProxyDNS != nil ||
		len(e.BypassHosts) > 0 ||
		len(e.DNSServers) > 0
}

// IsDirect reports whether this config explicitly opts out of host egress binding.
func (e *NetEgressConfig) IsDirect() bool {
	return e != nil && strings.EqualFold(strings.TrimSpace(e.Mode), "direct")
}

// IsInherit reports whether this config explicitly inherits parent egress settings.
func (e *NetEgressConfig) IsInherit() bool {
	return e != nil && strings.EqualFold(strings.TrimSpace(e.Mode), "inherit")
}

func (e *NetEgressConfig) toNetguard() netguard.EgressConfig {
	if e == nil {
		return netguard.EgressConfig{}
	}
	return netguard.EgressConfig{
		Interface:   strings.TrimSpace(e.Interface),
		LocalAddr:   strings.TrimSpace(e.LocalAddr),
		ProxyURL:    strings.TrimSpace(e.Proxy),
		ProxyDNS:    e.ProxyDNS != nil && *e.ProxyDNS,
		BypassHosts: append([]string(nil), e.BypassHosts...),
		DNSServers:  append([]string(nil), e.DNSServers...),
	}
}

// MarshalYAML emits scalar shorthand ("direct" / "inherit") when only Mode is set.
func (e NetEgressConfig) MarshalYAML() (any, error) {
	if e.IsZero() {
		return nil, nil
	}
	if !e.HasTransportFields() && e.AllowOptOut == nil {
		m := strings.ToLower(strings.TrimSpace(e.Mode))
		if m == "direct" || m == "inherit" {
			return m, nil
		}
	}
	type rawNetEgressConfig NetEgressConfig
	return rawNetEgressConfig(e), nil
}

// UnmarshalYAML accepts either a scalar ("direct" | "inherit") or a strict mapping.
func (e *NetEgressConfig) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		var s string
		if err := node.Decode(&s); err != nil {
			return err
		}
		m := strings.ToLower(strings.TrimSpace(s))
		switch m {
		case "":
			*e = NetEgressConfig{}
			return nil
		case "direct", "inherit":
			*e = NetEgressConfig{Mode: m}
			return nil
		default:
			return fmt.Errorf("egress shorthand must be \"direct\" or \"inherit\" (got %q)", s)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i].Value
			switch k {
			case "mode", "interface", "local_addr", "proxy", "proxy_dns", "bypass_hosts", "dns_servers", "allow_opt_out":
			default:
				return fmt.Errorf("unknown egress field %q", k)
			}
		}
		type rawNetEgressConfig NetEgressConfig
		var raw rawNetEgressConfig
		if err := node.Decode(&raw); err != nil {
			return err
		}
		*e = NetEgressConfig(raw)
		return nil
	default:
		return fmt.Errorf("egress must be a string (\"direct\"|\"inherit\") or mapping")
	}
}

// NetACLConfig defines a reusable or inline outbound network ACL rule set.
type NetACLConfig struct {
	Default         string           `yaml:"default,omitempty" json:"default,omitempty"`
	AllowHosts      []string         `yaml:"allow_hosts,omitempty" json:"allow_hosts,omitempty"`
	DenyHosts       []string         `yaml:"deny_hosts,omitempty" json:"deny_hosts,omitempty"`
	AllowCIDRs      []string         `yaml:"allow_cidrs,omitempty" json:"allow_cidrs,omitempty"`
	DenyCIDRs       []string         `yaml:"deny_cidrs,omitempty" json:"deny_cidrs,omitempty"`
	AllowPorts      []uint16         `yaml:"allow_ports,omitempty" json:"allow_ports,omitempty"`
	DenyPorts       []uint16         `yaml:"deny_ports,omitempty" json:"deny_ports,omitempty"`
	AllowUDP        *bool            `yaml:"allow_udp,omitempty" json:"allow_udp,omitempty"`
	AllowPrivate    *bool            `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
	AllowRawIP      *bool            `yaml:"allow_raw_ip,omitempty" json:"allow_raw_ip,omitempty"`
	MaxConns        int              `yaml:"max_conns,omitempty" json:"max_conns,omitempty"`
	MaxEgressBytes  string           `yaml:"max_egress_bytes,omitempty" json:"max_egress_bytes,omitempty"`
	MaxIngressBytes string           `yaml:"max_ingress_bytes,omitempty" json:"max_ingress_bytes,omitempty"`
	MaxTotalBytes   string           `yaml:"max_total_bytes,omitempty" json:"max_total_bytes,omitempty"`
	Egress          *NetEgressConfig `yaml:"egress,omitempty" json:"egress,omitempty"`
}

// NetChannelsConfig narrows engine-wide outbound ACLs per network channel.
type NetChannelsConfig struct {
	HTTP    *NetACLConfig `yaml:"http,omitempty"`
	Browser *NetACLConfig `yaml:"browser,omitempty"`
	Sandbox *NetACLConfig `yaml:"sandbox,omitempty"`
	SSH     *NetACLConfig `yaml:"ssh,omitempty"`
}

func (c NetChannelsConfig) channel(name string) *NetACLConfig {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "http":
		return c.HTTP
	case "browser":
		return c.Browser
	case "sandbox":
		return c.Sandbox
	case "ssh":
		return c.SSH
	default:
		return nil
	}
}

// NetAgentConfig selects an agent's network ACL either by naming an entry of
// profiles.net or by declaring an inline ACL object.
type NetAgentConfig struct {
	Profile  string
	IsInline bool
	Inline   NetACLConfig
}

// IsZero reports whether no network ACL override is set.
func (m NetAgentConfig) IsZero() bool {
	return !m.IsInline && strings.TrimSpace(m.Profile) == ""
}

// MarshalYAML preserves either the named profile string or inline block.
func (m NetAgentConfig) MarshalYAML() (any, error) {
	switch {
	case m.IsInline:
		return m.Inline, nil
	case m.Profile != "":
		return m.Profile, nil
	default:
		return nil, nil
	}
}

// UnmarshalYAML accepts either a profile name string or an inline NetACLConfig map.
func (m *NetAgentConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		return node.Decode(&m.Profile)
	}
	m.IsInline = true
	return node.Decode(&m.Inline)
}

func (n NetConfig) toACL() NetACLConfig {
	acl := NetACLConfig{
		Default:         n.Default,
		AllowHosts:      n.AllowHosts,
		DenyHosts:       n.DenyHosts,
		AllowCIDRs:      n.AllowCIDRs,
		DenyCIDRs:       n.DenyCIDRs,
		AllowPorts:      n.AllowPorts,
		DenyPorts:       n.DenyPorts,
		AllowUDP:        n.AllowUDP,
		AllowPrivate:    n.AllowPrivate,
		AllowRawIP:      n.AllowRawIP,
		MaxConns:        n.MaxConns,
		MaxEgressBytes:  n.MaxEgressBytes,
		MaxIngressBytes: n.MaxIngressBytes,
		MaxTotalBytes:   n.MaxTotalBytes,
		Egress:          n.Egress,
	}
	if acl.AllowPrivate == nil && n.HTTP.AllowPrivate {
		v := true
		acl.AllowPrivate = &v
	}
	return acl
}

func parseCIDRList(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			return nil, fmt.Errorf("empty CIDR entry")
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP/CIDR %q: %w", item, err)
		}
		unmapped := addr.Unmap()
		out = append(out, netip.PrefixFrom(unmapped, unmapped.BitLen()))
	}
	return out, nil
}

// ToPolicy converts a NetACLConfig into a netguard.Policy, inheriting omitted
// boolean flags from base so omitted child booleans never silently invert a parent
// while explicit child booleans can only narrow the parent in Narrow().
func (a NetACLConfig) ToPolicy(base netguard.Policy) (netguard.Policy, error) {
	allowCIDRs, err := parseCIDRList(a.AllowCIDRs)
	if err != nil {
		return netguard.Policy{}, fmt.Errorf("allow_cidrs: %w", err)
	}
	denyCIDRs, err := parseCIDRList(a.DenyCIDRs)
	if err != nil {
		return netguard.Policy{}, fmt.Errorf("deny_cidrs: %w", err)
	}
	parseOptBytes := func(field, s string) (int64, error) {
		if strings.TrimSpace(s) == "" {
			return 0, nil
		}
		n, err := ParseByteSize(s)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("%s: invalid byte size %q", field, s)
		}
		return n, nil
	}
	maxEgress, err := parseOptBytes("max_egress_bytes", a.MaxEgressBytes)
	if err != nil {
		return netguard.Policy{}, err
	}
	maxIngress, err := parseOptBytes("max_ingress_bytes", a.MaxIngressBytes)
	if err != nil {
		return netguard.Policy{}, err
	}
	maxTotal, err := parseOptBytes("max_total_bytes", a.MaxTotalBytes)
	if err != nil {
		return netguard.Policy{}, err
	}

	allowPrivate := base.AllowPrivate
	if a.AllowPrivate != nil {
		allowPrivate = *a.AllowPrivate
	}
	allowUDP := base.AllowUDP
	if a.AllowUDP != nil {
		allowUDP = *a.AllowUDP
	}
	allowRawIP := base.AllowRawIP
	if a.AllowRawIP != nil {
		allowRawIP = *a.AllowRawIP
	}

	pol := netguard.Policy{
		Default:         strings.ToLower(strings.TrimSpace(a.Default)),
		AllowHosts:      append([]string(nil), a.AllowHosts...),
		DenyHosts:       append([]string(nil), a.DenyHosts...),
		AllowCIDRs:      allowCIDRs,
		DenyCIDRs:       denyCIDRs,
		AllowPorts:      append([]uint16(nil), a.AllowPorts...),
		DenyPorts:       append([]uint16(nil), a.DenyPorts...),
		AllowUDP:        allowUDP,
		AllowPrivate:    allowPrivate,
		AllowRawIP:      allowRawIP,
		MaxConns:        a.MaxConns,
		MaxEgressBytes:  maxEgress,
		MaxIngressBytes: maxIngress,
		MaxTotalBytes:   maxTotal,
	}
	if err := pol.Validate(); err != nil {
		return netguard.Policy{}, err
	}
	return pol, nil
}

// EgressOptOutAllowed reports whether per-channel, per-agent, or per-tool
// egress opt-outs/overrides are permitted. Defaults to false in hosted mode
// and true in self-hosted mode unless net.egress.allow_opt_out is set.
func (c *Config) EgressOptOutAllowed() bool {
	if c != nil && c.Net.Egress != nil && c.Net.Egress.AllowOptOut != nil {
		return *c.Net.Egress.AllowOptOut
	}
	if c != nil && c.HostedMode() {
		return false
	}
	return true
}

func isDeferredProxyRef(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	ref := ParseSecretRef(s)
	return ref.Cred != "" || ref.Env != "" || strings.Contains(s, "${")
}

func validateEgressConfig(e *NetEgressConfig, isRoot, optOutAllowed, allowSecretRef bool) error {
	if e == nil || e.IsZero() {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(e.Mode))
	switch mode {
	case "", "inherit", "direct", "custom":
	default:
		return fmt.Errorf("egress.mode must be inherit, direct, or custom (got %q)", e.Mode)
	}
	if !isRoot && e.AllowOptOut != nil {
		return fmt.Errorf("egress.allow_opt_out may only be set on top-level net.egress")
	}
	if e.IsDirect() && e.HasTransportFields() {
		return fmt.Errorf("egress mode \"direct\" cannot be combined with interface, local_addr, proxy, proxy_dns, or bypass_hosts")
	}
	if e.IsInherit() && e.HasTransportFields() {
		return fmt.Errorf("egress mode \"inherit\" cannot be combined with transport overrides")
	}
	if !isRoot && !e.IsInherit() && !optOutAllowed {
		return fmt.Errorf("egress opt-out/override is disabled (net.egress.allow_opt_out is false or hosted mode default)")
	}
	ng := e.toNetguard()
	if allowSecretRef && isDeferredProxyRef(ng.ProxyURL) {
		ng.ProxyURL = ""
	}
	return ng.Validate()
}

func applyChildEgress(parent netguard.Policy, child *NetEgressConfig, optOutAllowed, allowSecretRef bool) (netguard.Policy, error) {
	if child == nil || child.IsZero() || child.IsInherit() {
		return parent, nil
	}
	if err := validateEgressConfig(child, false, optOutAllowed, allowSecretRef); err != nil {
		return netguard.Policy{}, err
	}
	if child.IsDirect() {
		parent.Egress = netguard.EgressConfig{}
		parent.EgressDirect = true
		return parent, nil
	}
	ng := child.toNetguard()
	if allowSecretRef && isDeferredProxyRef(ng.ProxyURL) {
		ng.ProxyURL = ""
	}
	parent.Egress = ng
	parent.EgressDirect = false
	return parent, nil
}

// BaseNetPolicy returns the engine-wide outbound ACL compiled from cfg.Net.
func (c *Config) BaseNetPolicy() (netguard.Policy, error) {
	return c.baseNetPolicy(false)
}

func (c *Config) baseNetPolicy(allowSecretRef bool) (netguard.Policy, error) {
	if c == nil {
		return netguard.Policy{}, nil
	}
	acl := c.Net.toACL()
	pol, err := acl.ToPolicy(netguard.Policy{})
	if err != nil {
		return netguard.Policy{}, err
	}
	if acl.Egress != nil && !acl.Egress.IsZero() {
		if err := validateEgressConfig(acl.Egress, true, c.EgressOptOutAllowed(), allowSecretRef); err != nil {
			return netguard.Policy{}, err
		}
		if !acl.Egress.IsDirect() && !acl.Egress.IsInherit() {
			ng := acl.Egress.toNetguard()
			if allowSecretRef && isDeferredProxyRef(ng.ProxyURL) {
				ng.ProxyURL = ""
			}
			pol.Egress = ng
		}
	}
	return pol, nil
}

// ChannelNetPolicy returns the engine-wide ACL narrowed by net.channels.<channel>.
func (c *Config) ChannelNetPolicy(channel string) (netguard.Policy, error) {
	return c.channelNetPolicy(channel, false)
}

func (c *Config) channelNetPolicy(channel string, allowSecretRef bool) (netguard.Policy, error) {
	base, err := c.baseNetPolicy(allowSecretRef)
	if err != nil {
		return netguard.Policy{}, err
	}
	if c == nil {
		return base, nil
	}
	if ch := c.Net.Channels.channel(channel); ch != nil {
		child, err := ch.ToPolicy(base)
		if err != nil {
			return netguard.Policy{}, fmt.Errorf("net.channels.%s: %w", channel, err)
		}
		narrowed := base.Narrow(child)
		return applyChildEgress(narrowed, ch.Egress, c.EgressOptOutAllowed(), allowSecretRef)
	}
	return base, nil
}

// ResolveAgentNetPolicy computes the effective ACL for an agent (or spawn template)
// on the named channel ("http", "browser", "sandbox", "ssh") by monotonically
// narrowing the engine channel policy with the agent's net profile or inline ACL.
func (c *Config) ResolveAgentNetPolicy(agentNet NetAgentConfig, channel string) (netguard.Policy, error) {
	parent, err := c.ChannelNetPolicy(channel)
	if err != nil {
		return netguard.Policy{}, err
	}
	if agentNet.IsZero() || c == nil {
		return parent, nil
	}
	var acl NetACLConfig
	if agentNet.IsInline {
		acl = agentNet.Inline
	} else {
		prof, ok := c.Profiles.Net[agentNet.Profile]
		if !ok {
			return netguard.Policy{}, fmt.Errorf("unknown net profile %q", agentNet.Profile)
		}
		acl = prof
	}
	child, err := acl.ToPolicy(parent)
	if err != nil {
		return netguard.Policy{}, err
	}
	narrowed := parent.Narrow(child)
	return applyChildEgress(narrowed, acl.Egress, c.EgressOptOutAllowed(), false)
}

// ResolveToolEgressPolicy applies an optional per-tool/MCP/search egress
// override or opt-out on top of base, enforcing net.egress.allow_opt_out.
func (c *Config) ResolveToolEgressPolicy(base netguard.Policy, egress *NetEgressConfig, owner string) (netguard.Policy, error) {
	optOutAllowed := true
	if c != nil {
		optOutAllowed = c.EgressOptOutAllowed()
	}
	pol, err := applyChildEgress(base, egress, optOutAllowed, false)
	if err != nil {
		if owner != "" {
			return netguard.Policy{}, fmt.Errorf("%s: %w", owner, err)
		}
		return netguard.Policy{}, err
	}
	return pol, nil
}

// ResolveCellEgress applies a host-defined profiles.egress entry (selected by
// cellProfile, or falling back to runtime.cells.{plan_egress_profiles,default_egress_profile})
// on top of base. Unknown profile names fail closed with DenyAll: true.
func (c *Config) ResolveCellEgress(cellProfile, plan string, base netguard.Policy) (netguard.Policy, error) {
	base.EgressDirect = false
	if c == nil {
		return base, nil
	}
	profName := strings.TrimSpace(cellProfile)
	if profName == "" {
		profName = c.Runtime.Cells.EgressProfileForPlan(plan)
	}
	if profName == "" {
		return base, nil
	}
	prof, ok := c.Profiles.Egress[profName]
	if !ok {
		return netguard.Policy{DenyAll: true}, fmt.Errorf("unknown egress profile %q", profName)
	}
	if err := validateEgressConfig(&prof, false, true, false); err != nil {
		return netguard.Policy{DenyAll: true}, fmt.Errorf("profiles.egress.%s: %w", profName, err)
	}
	if prof.IsDirect() {
		out := base
		out.Egress = netguard.EgressConfig{}
		out.EgressDirect = false
		out.EgressOverride = true
		return out, nil
	}
	if prof.IsInherit() || prof.IsZero() {
		return base, nil
	}
	out := base
	out.Egress = prof.toNetguard()
	out.EgressDirect = false
	out.EgressOverride = true
	return out, nil
}

// ResolveEgressSecrets resolves ${VAR} and cred:<service> references in every
// configured egress.proxy field and validates the resulting transport settings.
func (c *Config) ResolveEgressSecrets(ctx context.Context, res *Resolver) error {
	if c == nil {
		return nil
	}
	optOutAllowed := c.EgressOptOutAllowed()
	resolveOne := func(label string, e *NetEgressConfig, isRoot bool) error {
		if e == nil || e.IsZero() {
			return nil
		}
		if raw := strings.TrimSpace(e.Proxy); raw != "" {
			if ref := ParseSecretRef(raw); ref.Cred != "" || ref.Env != "" {
				if res == nil {
					return fmt.Errorf("%s.egress.proxy: unresolved credential %q", label, CredentialName(raw))
				}
				v, ok := res.Resolve(ctx, raw)
				if !ok || strings.TrimSpace(v) == "" {
					return fmt.Errorf("%s.egress.proxy: unresolved credential %q", label, CredentialName(raw))
				}
				e.Proxy = v
			} else if strings.Contains(raw, "${") {
				expanded := expandEnvString(raw)
				if strings.TrimSpace(expanded) == "" {
					return fmt.Errorf("%s.egress.proxy: expanded to empty string", label)
				}
				e.Proxy = expanded
			}
		}
		if err := validateEgressConfig(e, isRoot, optOutAllowed, false); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		return nil
	}

	if err := resolveOne("net", c.Net.Egress, true); err != nil {
		return err
	}
	for chName, chACL := range map[string]*NetACLConfig{
		"http":    c.Net.Channels.HTTP,
		"browser": c.Net.Channels.Browser,
		"sandbox": c.Net.Channels.Sandbox,
		"ssh":     c.Net.Channels.SSH,
	} {
		if chACL != nil {
			if err := resolveOne("net.channels."+chName, chACL.Egress, false); err != nil {
				return err
			}
		}
	}
	for pname, prof := range c.Profiles.Net {
		if prof.Egress != nil {
			if err := resolveOne("profiles.net."+pname, prof.Egress, false); err != nil {
				return err
			}
		}
	}
	for pname, prof := range c.Profiles.Egress {
		if err := validateEgressConfig(&prof, false, true, true); err != nil {
			return fmt.Errorf("profiles.egress.%s: %w", pname, err)
		}
		if raw := strings.TrimSpace(prof.Proxy); raw != "" {
			if ref := ParseSecretRef(raw); ref.Cred != "" || ref.Env != "" {
				if res == nil {
					return fmt.Errorf("profiles.egress.%s.proxy: unresolved credential %q", pname, CredentialName(raw))
				}
				v, ok := res.Resolve(ctx, raw)
				if !ok || strings.TrimSpace(v) == "" {
					return fmt.Errorf("profiles.egress.%s.proxy: unresolved credential %q", pname, CredentialName(raw))
				}
				prof.Proxy = v
			} else if strings.Contains(raw, "${") {
				expanded := expandEnvString(raw)
				if strings.TrimSpace(expanded) == "" {
					return fmt.Errorf("profiles.egress.%s.proxy: expanded to empty string", pname)
				}
				prof.Proxy = expanded
			}
		}
		if err := validateEgressConfig(&prof, false, true, false); err != nil {
			return fmt.Errorf("profiles.egress.%s: %w", pname, err)
		}
		c.Profiles.Egress[pname] = prof
	}
	for aname, ag := range c.Agents {
		if ag.Net.IsInline && ag.Net.Inline.Egress != nil {
			if err := resolveOne("agents."+aname+".net", ag.Net.Inline.Egress, false); err != nil {
				return err
			}
		}
	}
	for pname, sp := range c.Profiles.Agent {
		if sp.Net.IsInline && sp.Net.Inline.Egress != nil {
			if err := resolveOne("profiles.agent."+pname+".net", sp.Net.Inline.Egress, false); err != nil {
				return err
			}
		}
	}
	for i := range c.Tools.HTTP {
		t := &c.Tools.HTTP[i]
		if t.Egress != nil {
			if err := resolveOne("tools.http."+t.Name, t.Egress, false); err != nil {
				return err
			}
		}
	}
	for sname, s := range c.MCP.Servers {
		if s.Egress != nil {
			if err := resolveOne("mcp.servers."+sname, s.Egress, false); err != nil {
				return err
			}
		}
		if s.Sandbox != nil && s.Sandbox.Net.IsInline && s.Sandbox.Net.Inline.Egress != nil {
			if err := resolveOne("mcp.servers."+sname+".sandbox.net", s.Sandbox.Net.Inline.Egress, false); err != nil {
				return err
			}
		}
	}
	for ename, eng := range c.Search.Engines {
		if eng.Egress != nil {
			if err := resolveOne("search.engines."+ename, eng.Egress, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNetConfig(path string, c *Config) error {
	if c == nil {
		return nil
	}
	if _, err := c.baseNetPolicy(true); err != nil {
		return fmt.Errorf("%s: net: %w", path, err)
	}
	for _, ch := range []string{"http", "browser", "sandbox", "ssh"} {
		if _, err := c.channelNetPolicy(ch, true); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	optOutAllowed := c.EgressOptOutAllowed()
	for pname, prof := range c.Profiles.Net {
		if _, err := prof.ToPolicy(netguard.Policy{}); err != nil {
			return fmt.Errorf("%s: profiles.net.%s: %w", path, pname, err)
		}
		if err := validateEgressConfig(prof.Egress, false, optOutAllowed, true); err != nil {
			return fmt.Errorf("%s: profiles.net.%s: %w", path, pname, err)
		}
	}
	for pname, prof := range c.Profiles.Egress {
		if !validEgressProfileName(pname) {
			return fmt.Errorf("%s: profiles.egress.%s: invalid profile name (want 1-64 chars of [A-Za-z0-9_.-])", path, pname)
		}
		if err := validateEgressConfig(&prof, false, true, true); err != nil {
			return fmt.Errorf("%s: profiles.egress.%s: %w", path, pname, err)
		}
	}
	return nil
}

func validEgressProfileName(name string) bool {
	if name == "" || len(name) > 64 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func (c *Config) validateNetRef(path, owner string, ref NetAgentConfig) error {
	if ref.IsZero() {
		return nil
	}
	optOutAllowed := true
	if c != nil {
		optOutAllowed = c.EgressOptOutAllowed()
	}
	if ref.IsInline {
		if _, err := ref.Inline.ToPolicy(netguard.Policy{}); err != nil {
			return fmt.Errorf("%s: %s net: %w", path, owner, err)
		}
		if err := validateEgressConfig(ref.Inline.Egress, false, optOutAllowed, true); err != nil {
			return fmt.Errorf("%s: %s net: %w", path, owner, err)
		}
		return nil
	}
	if c == nil || c.Profiles.Net == nil {
		return fmt.Errorf("%s: %s references unknown net profile %q", path, owner, ref.Profile)
	}
	if _, ok := c.Profiles.Net[ref.Profile]; !ok {
		return fmt.Errorf("%s: %s references unknown net profile %q", path, owner, ref.Profile)
	}
	return nil
}
