package caps

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/drivers/shell"
)

// SSHHandlers returns the per-agent remote SSH op handler map, gated under
// capability "net.ssh", with default strict netguard outbound rules.
func SSHHandlers(front *shellops.Front, agent string) map[string]session.OpHandler {
	return SSHHandlersWithPolicy(front, agent, netguard.Policy{})
}

// SSHHandlersWithPolicy returns the per-agent remote SSH op handler map,
// gated under capability "net.ssh" and enforcing policy on every ssh.spawn dial.
//
// An SSH handle is a real remote connection managed by front.SSH, optionally
// defaulting host/user/auth/workdir/env from the agent's bound SSH profile
// (agents.<name>.ssh) and copying a project snapshot or session scratch files
// onto the remote host at spawn time.
func SSHHandlersWithPolicy(front *shellops.Front, agent string, policy netguard.Policy) map[string]session.OpHandler {
	requireSSH := func(opName, handleID string) error {
		if front == nil || front.SSH == nil {
			return fmt.Errorf("%s: no remote SSH support in this engine", opName)
		}
		if shellops.IsSandboxHandle(handleID) {
			return fmt.Errorf("%s: expected an SSH handle from ssh.spawn (use shell.* for sandbox handles)", opName)
		}
		return nil
	}

	return map[string]session.OpHandler{
		"ssh.spawn": func(ctx context.Context, op session.Op) (string, bool) {
			owner, err := opOwned(ctx, "ssh.spawn")
			if err != nil {
				return opFail(err)
			}
			return spawnSSH(ctx, front, agent, owner, op, policy)
		},

		"ssh.exec": func(ctx context.Context, op session.Op) (string, bool) {
			owner, err := opOwned(ctx, "ssh.exec")
			if err != nil {
				return opFail(err)
			}
			if err := requireSSH("ssh.exec", op.ShellHandle); err != nil {
				return opFail(err)
			}
			execCtx := ctx
			if op.Timeout > 0 {
				var cancel context.CancelFunc
				execCtx, cancel = context.WithTimeout(ctx, time.Duration(op.Timeout*float64(time.Second)))
				defer cancel()
			}
			result, err := front.SSH.Exec(execCtx, owner, op.ShellHandle, op.Cmd)
			if err != nil {
				return opFail(err)
			}
			return opOKJSON(result)
		},

		"ssh.read": func(ctx context.Context, op session.Op) (string, bool) {
			owner, err := opOwned(ctx, "ssh.read")
			if err != nil {
				return opFail(err)
			}
			if err := requireSSH("ssh.read", op.ShellHandle); err != nil {
				return opFail(err)
			}
			b, err := front.SSH.Read(ctx, owner, op.ShellHandle, op.Path)
			if err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true, "path": op.Path, "content": string(b)})
		},

		"ssh.write": func(ctx context.Context, op session.Op) (string, bool) {
			owner, err := opOwned(ctx, "ssh.write")
			if err != nil {
				return opFail(err)
			}
			if err := requireSSH("ssh.write", op.ShellHandle); err != nil {
				return opFail(err)
			}
			if err := front.SSH.Write(ctx, owner, op.ShellHandle, op.Path, []byte(op.Content)); err != nil {
				return opFail(err)
			}
			return "true", true
		},

		"ssh.close": func(ctx context.Context, op session.Op) (string, bool) {
			owner, err := opOwned(ctx, "ssh.close")
			if err != nil {
				return opFail(err)
			}
			if err := requireSSH("ssh.close", op.ShellHandle); err != nil {
				return opFail(err)
			}
			if err := front.SSH.Destroy(ctx, owner, op.ShellHandle); err != nil {
				return opFail(err)
			}
			return "true", true
		},
	}
}

// mergeSSHOpts combines any bound agents.<name>.ssh profile defaults from ctx
// with explicit overrides passed on ssh.spawn, rejecting host overrides unless
// the profile sets allow_host_override: true.
func mergeSSHOpts(ctx context.Context, op session.Op) (opts shell.SpawnOpts, boundHost string, matchedBoundHost bool, err error) {
	base, hasProfile := shellops.SSHProfile(ctx)
	boundHost = strings.TrimSpace(base.Host)
	if hasProfile && boundHost != "" && strings.TrimSpace(op.Host) != "" &&
		!strings.EqualFold(strings.TrimSpace(op.Host), boundHost) && !base.AllowHostOverride {
		return shell.SpawnOpts{}, boundHost, false, fmt.Errorf("ssh.spawn: host override is disabled for this ssh profile (set allow_host_override: true to allow)")
	}
	if op.WorkDir != "" {
		base.WorkDir = op.WorkDir
	}
	if op.Host != "" {
		base.Host = op.Host
	}
	if op.User != "" {
		base.User = op.User
	}
	if op.Password != "" {
		base.Password = op.Password
	}
	if op.KeyFile != "" {
		return shell.SpawnOpts{}, boundHost, false, fmt.Errorf("ssh key_file must be configured by the host")
	}
	if len(op.ShellOpts) > 0 {
		base.ShellOpts = op.ShellOpts
	}
	if len(op.ShellEnv) > 0 || len(base.Env) > 0 {
		merged := make(map[string]string, len(base.Env)+len(op.ShellEnv))
		for k, v := range base.Env {
			merged[k] = v
		}
		for k, v := range op.ShellEnv {
			merged[k] = v
		}
		base.Env = merged
	}
	matchedBoundHost = hasProfile && boundHost != "" && strings.EqualFold(strings.TrimSpace(base.Host), boundHost)
	return base, boundHost, matchedBoundHost, nil
}

func sshDialPolicy(basePolicy netguard.Policy, host string, matchedBoundHost bool) (netguard.Policy, error) {
	if strings.TrimSpace(host) == "" {
		if basePolicy.DenyAll {
			return netguard.Policy{}, basePolicy.CheckHost("")
		}
		// Let the configured provider handle empty hosts (real SSHProvider fails with
		// "ssh: host is required"; fake test providers may omit Host).
		return basePolicy, nil
	}
	h, port := splitHostPortDefault22(host)
	// Always validate the target host+port against explicit ACL rules first.
	// When the target is an IP literal and matchedBoundHost is true (operator
	// explicitly configured profiles.ssh.<name>.host), exempt only the default
	// non-public block unless an explicit DenyCIDR/Default:deny/AllowHosts forbids it.
	if !matchedBoundHost {
		if err := basePolicy.CheckHostPort(h, port); err != nil {
			return netguard.Policy{}, err
		}
		return basePolicy, nil
	}
	if err := basePolicy.CheckPort(port); err != nil {
		return netguard.Policy{}, err
	}
	pol := basePolicy
	pol.AllowPrivate = true
	if ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")); err == nil {
		unmapped := ip.Unmap()
		pfx := netip.PrefixFrom(unmapped, unmapped.BitLen())
		if err := basePolicy.CheckHost(h); err == nil {
			pol.AllowCIDRs = append(append([]netip.Prefix(nil), basePolicy.AllowCIDRs...), pfx)
		} else if !basePolicy.DenyAll && len(basePolicy.DenyHosts) == 0 && !matchesDenyCIDR(basePolicy, unmapped) {
			// CheckHost failed only because AllowPrivate was false and this IP is private,
			// OR because AllowHosts/Default:deny rejected it. Only exempt when AllowHosts
			// wasn't explicitly set and Default != "deny".
			if !strings.EqualFold(strings.TrimSpace(basePolicy.Default), "deny") && len(basePolicy.AllowHosts) == 0 {
				pol.AllowCIDRs = append(append([]netip.Prefix(nil), basePolicy.AllowCIDRs...), pfx)
			} else {
				return netguard.Policy{}, err
			}
		} else {
			return netguard.Policy{}, err
		}
	} else {
		if err := basePolicy.CheckHost(h); err != nil {
			return netguard.Policy{}, err
		}
	}
	return pol, nil
}

func matchesDenyCIDR(pol netguard.Policy, addr netip.Addr) bool {
	for _, p := range pol.DenyCIDRs {
		if p.Masked().Contains(addr) {
			return true
		}
	}
	return false
}

func splitHostPortDefault22(raw string) (string, uint16) {
	s := strings.TrimSpace(raw)
	if h, p, err := net.SplitHostPort(s); err == nil {
		if n, perr := strconv.ParseUint(p, 10, 16); perr == nil && n > 0 {
			return h, uint16(n)
		}
		return h, 22
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), 22
}

// spawnSSH opens a connection to a remote machine and, when asked, copies a
// project snapshot or the session's scratch files onto it before the handle
// reports ready.
func spawnSSH(ctx context.Context, front *shellops.Front, agent, owner string, op session.Op, policy netguard.Policy) (string, bool) {
	if front == nil || front.SSH == nil {
		return opFail(errors.New("ssh.spawn: no remote SSH support in this engine"))
	}
	mgr, fm := front.SSH, front.Files
	wantCheckout := op.Project != ""
	wantScratch := op.ScratchMount != ""
	if (wantCheckout || wantScratch) && fm == nil {
		return opFail(fmt.Errorf("ssh.spawn: files store unavailable (disabled at boot)"))
	}
	if wantCheckout && len(op.Volumes) == 0 {
		return opFail(fmt.Errorf("ssh.spawn: checkout requires a volume mount (volumes = {\"host:container\"})"))
	}
	opts, _, matchedBoundHost, err := mergeSSHOpts(ctx, op)
	if err != nil {
		metrics.Inc("sandclave_net_egress_blocked")
		return opFail(err)
	}
	dialPol, err := sshDialPolicy(policy, opts.Host, matchedBoundHost)
	if err != nil {
		metrics.Inc("sandclave_net_egress_blocked")
		return opFail(fmt.Errorf("ssh.spawn: %w", err))
	}
	opts.NetPolicy = &dialPol

	h, err := mgr.Spawn(ctx, owner, shellops.SSH, opts)
	if err != nil {
		if netguard.IsBlocked(err) {
			metrics.Inc("sandclave_net_egress_blocked")
		}
		return opFail(err)
	}
	// Materialize BEFORE the handle reports ready: a caller that gets a handle
	// back can exec immediately and see every file. A failure mid-copy closes
	// the half-prepared connection rather than leaving it live and misleading.
	if wantCheckout {
		if err := checkoutInto(ctx, mgr, fm, h.ID, owner, shellops.Scope(ctx, agent), op.Project, op.Ref, op.Volumes[0]); err != nil {
			_ = mgr.Destroy(ctx, owner, h.ID)
			return opFail(err)
		}
	}
	if wantScratch {
		if err := scratchInto(ctx, mgr, fm, h.ID, owner, op.Owner, op.ScratchMount); err != nil {
			_ = mgr.Destroy(ctx, owner, h.ID)
			return opFail(err)
		}
	}
	return opOKJSON(map[string]any{"id": h.ID, "provider": h.Provider, "state": int(h.State)})
}

// checkoutInto resolves the project's snapshot and writes every file into the
// remote directory of the first volume mount. Remote paths are POSIX
// regardless of the host OS.
//
// The word "checkout" in the error below is load-bearing beyond this engine: a
// deployment's cold-start retry matches on it to tell "this project has nothing
// to check out yet" from a broken shell, and falls back to a bare shell on
// that basis. Reword it only together with a structured alternative — the test
// TestShellSpawnCheckoutFailureNamesCheckout is what will stop you.
func checkoutInto(ctx context.Context, mgr *shell.Manager, fm *files.Manager, handleID, owner, scope, project, ref, volume string) error {
	if ref == "" {
		ref = "main"
	}
	dest := volumeContainerDir(volume)
	if dest == "" {
		return fmt.Errorf("ssh.spawn: volume %q has no container path", volume)
	}
	man, err := fm.Checkout(ctx, scope, project, ref)
	if err != nil {
		return fmt.Errorf("ssh.spawn: checkout %s@%s: %w", project, ref, err)
	}
	for _, f := range man.Files {
		b, err := fm.ReadBlobScoped(ctx, scope, f.Handle, fm.MaxFileBytes())
		if err != nil {
			return fmt.Errorf("ssh.spawn: read %s: %w", f.Path, err)
		}
		if err := mgr.Write(ctx, owner, handleID, path.Join(dest, f.Path), b); err != nil {
			return fmt.Errorf("ssh.spawn: materialize %s: %w", f.Path, err)
		}
	}
	return nil
}

// scratchInto copies every live scratch record of the owning session into the
// given remote directory.
func scratchInto(ctx context.Context, mgr *shell.Manager, fm *files.Manager, handleID, owner, sessionKey, dest string) error {
	entries, err := fm.ScratchList(ctx, sessionKey)
	if err != nil {
		return err
	}
	for _, e := range entries {
		b, err := fm.ReadBlobScoped(ctx, e.Scope, e.Handle, fm.MaxFileBytes())
		if err != nil {
			return fmt.Errorf("ssh.spawn: read scratch %s: %w", e.Path, err)
		}
		if err := mgr.Write(ctx, owner, handleID, path.Join(dest, e.Path), b); err != nil {
			return fmt.Errorf("ssh.spawn: materialize scratch %s: %w", e.Path, err)
		}
	}
	return nil
}
