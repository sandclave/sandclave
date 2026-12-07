package config

import (
	"fmt"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

// NetACLConfig defines a reusable or inline outbound network ACL rule set.
type NetACLConfig struct {
	Default         string   `yaml:"default,omitempty" json:"default,omitempty"`
	AllowHosts      []string `yaml:"allow_hosts,omitempty" json:"allow_hosts,omitempty"`
	DenyHosts       []string `yaml:"deny_hosts,omitempty" json:"deny_hosts,omitempty"`
	AllowCIDRs      []string `yaml:"allow_cidrs,omitempty" json:"allow_cidrs,omitempty"`
	DenyCIDRs       []string `yaml:"deny_cidrs,omitempty" json:"deny_cidrs,omitempty"`
	AllowPorts      []uint16 `yaml:"allow_ports,omitempty" json:"allow_ports,omitempty"`
	DenyPorts       []uint16 `yaml:"deny_ports,omitempty" json:"deny_ports,omitempty"`
	AllowUDP        *bool    `yaml:"allow_udp,omitempty" json:"allow_udp,omitempty"`
	AllowPrivate    *bool    `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
	AllowRawIP      *bool    `yaml:"allow_raw_ip,omitempty" json:"allow_raw_ip,omitempty"`
	MaxConns        int      `yaml:"max_conns,omitempty" json:"max_conns,omitempty"`
	MaxEgressBytes  string   `yaml:"max_egress_bytes,omitempty" json:"max_egress_bytes,omitempty"`
	MaxIngressBytes string   `yaml:"max_ingress_bytes,omitempty" json:"max_ingress_bytes,omitempty"`
	MaxTotalBytes   string   `yaml:"max_total_bytes,omitempty" json:"max_total_bytes,omitempty"`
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

// BaseNetPolicy returns the engine-wide outbound ACL compiled from cfg.Net.
func (c *Config) BaseNetPolicy() (netguard.Policy, error) {
	if c == nil {
		return netguard.Policy{}, nil
	}
	return c.Net.toACL().ToPolicy(netguard.Policy{})
}

// ChannelNetPolicy returns the engine-wide ACL narrowed by net.channels.<channel>.
func (c *Config) ChannelNetPolicy(channel string) (netguard.Policy, error) {
	base, err := c.BaseNetPolicy()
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
		return base.Narrow(child), nil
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
	return parent.Narrow(child), nil
}

func validateNetConfig(path string, c *Config) error {
	if c == nil {
		return nil
	}
	if _, err := c.BaseNetPolicy(); err != nil {
		return fmt.Errorf("%s: net: %w", path, err)
	}
	for _, ch := range []string{"http", "browser", "sandbox", "ssh"} {
		if _, err := c.ChannelNetPolicy(ch); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	for pname, prof := range c.Profiles.Net {
		if _, err := prof.ToPolicy(netguard.Policy{}); err != nil {
			return fmt.Errorf("%s: profiles.net.%s: %w", path, pname, err)
		}
	}
	return nil
}

func (c *Config) validateNetRef(path, owner string, ref NetAgentConfig) error {
	if ref.IsZero() {
		return nil
	}
	if ref.IsInline {
		if _, err := ref.Inline.ToPolicy(netguard.Policy{}); err != nil {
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
