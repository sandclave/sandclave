package shell

import (
	"bytes"
	"context"
	"fmt"
	"golang.org/x/crypto/ssh/knownhosts"
	"log/slog"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

// SSHProvider implements ShellProvider for a remote SSH connection to an
// already-running host (the host is supplied in SpawnOpts; nothing here
// provisions it). Exec/Read/Write reuse the shared sshExec/sshRead/sshWrite
// helpers below for the life of the handle.
type SSHProvider struct {
	log *slog.Logger
}

// NewSSHProvider creates the SSH shell provider.
func NewSSHProvider(log *slog.Logger) *SSHProvider {
	return &SSHProvider{log: log.With("provider", "ssh")}
}

func (p *SSHProvider) Name() string { return "ssh" }

type sshHandleState struct {
	client  *ssh.Client
	workDir string
	env     map[string]string
}

func validSSHEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isNum := c >= '0' && c <= '9'
		if i == 0 {
			if !isAlpha {
				return false
			}
		} else if !isAlpha && !isNum {
			return false
		}
	}
	return true
}

func (p *SSHProvider) Spawn(ctx context.Context, opts SpawnOpts) (*Handle, error) {
	if opts.Host == "" {
		return nil, fmt.Errorf("ssh: host is required")
	}
	if opts.User == "" {
		return nil, fmt.Errorf("ssh: user is required")
	}
	var cleanEnv map[string]string
	if len(opts.Env) > 0 {
		cleanEnv = make(map[string]string, len(opts.Env))
		for k, v := range opts.Env {
			if !validSSHEnvKey(k) {
				return nil, fmt.Errorf("ssh: invalid env key %q", k)
			}
			cleanEnv[k] = v
		}
	}

	client, err := sshDial(ctx, opts.Host, opts.User, opts)
	if err != nil {
		return nil, err
	}
	h := &Handle{
		ID:       "ssh-" + uuid.New().String()[:8],
		Provider: "ssh",
		State:    HandleRunning,
		Meta: map[string]any{
			"host": opts.Host,
			"user": opts.User,
		},
		internal: &sshHandleState{
			client:  client,
			workDir: strings.TrimSpace(opts.WorkDir),
			env:     cleanEnv,
		},
	}
	return h, nil
}

func sshStateFromHandle(h *Handle) (*sshHandleState, error) {
	switch st := h.internal.(type) {
	case *sshHandleState:
		if st == nil || st.client == nil {
			return nil, fmt.Errorf("ssh: handle has no active client")
		}
		return st, nil
	case *ssh.Client:
		if st == nil {
			return nil, fmt.Errorf("ssh: handle has no active client")
		}
		return &sshHandleState{client: st}, nil
	default:
		return nil, fmt.Errorf("ssh: invalid handle state")
	}
}

func (p *SSHProvider) Exec(ctx context.Context, handle *Handle, cmdStr string) (*ExecResult, error) {
	st, err := sshStateFromHandle(handle)
	if err != nil {
		return nil, err
	}
	return sshExecWithState(ctx, st, cmdStr)
}

func (p *SSHProvider) Read(ctx context.Context, handle *Handle, filePath string) ([]byte, error) {
	st, err := sshStateFromHandle(handle)
	if err != nil {
		return nil, err
	}
	return sshRead(ctx, st.client, resolveSSHPath(st.workDir, filePath))
}

func (p *SSHProvider) Write(ctx context.Context, handle *Handle, filePath string, content []byte) error {
	st, err := sshStateFromHandle(handle)
	if err != nil {
		return err
	}
	return sshWrite(ctx, st.client, resolveSSHPath(st.workDir, filePath), content)
}

func (p *SSHProvider) Destroy(ctx context.Context, handle *Handle) error {
	st, err := sshStateFromHandle(handle)
	if err != nil {
		return err
	}
	err = st.client.Close()
	handle.State = HandleDestroyed
	return err
}

func (p *SSHProvider) Alive(handle *Handle) bool {
	st, err := sshStateFromHandle(handle)
	if err != nil {
		return false
	}
	return sshAlive(st.client)
}

// sshDial connects to host (host[:port]) as user with the auth derived from opts
// (password and/or key_file). Outbound dialing passes through netguard.Policy.DialContext
// so host, port, CIDR, and post-DNS IP ACLs apply before and at TCP connect.
func sshDial(ctx context.Context, host, user string, opts SpawnOpts) (*ssh.Client, error) {
	auth, err := sshAuth(opts)
	if err != nil {
		return nil, err
	}
	hostPort := strings.TrimSpace(host)
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		stripped := strings.TrimSuffix(strings.TrimPrefix(hostPort, "["), "]")
		hostPort = net.JoinHostPort(stripped, "22")
	}

	var pol netguard.Policy
	if opts.NetPolicy != nil {
		pol = *opts.NetPolicy
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	verify, err := knownhosts.New(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil {
		return nil, fmt.Errorf("ssh known hosts: %w", err)
	}
	conn, err := pol.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", host, err)
	}

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: verify,
		Timeout:         30 * time.Second,
	}

	type result struct {
		client *ssh.Client
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		c, chans, reqs, serr := ssh.NewClientConn(conn, hostPort, cfg)
		if serr != nil {
			_ = conn.Close()
			ch <- result{err: serr}
			return
		}
		ch <- result{client: ssh.NewClient(c, chans, reqs)}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("ssh dial %s: %w", host, r.err)
		}
		return r.client, nil
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	}
}

func sshAuth(opts SpawnOpts) ([]ssh.AuthMethod, error) {
	var auth []ssh.AuthMethod
	if opts.Password != "" {
		auth = append(auth, ssh.Password(opts.Password))
	}
	if opts.KeyFile != "" {
		b, err := os.ReadFile(opts.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read ssh key %s: %w", opts.KeyFile, err)
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("parse ssh key %s: %w", opts.KeyFile, err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if len(auth) == 0 {
		return nil, fmt.Errorf("ssh: password or key_file is required")
	}
	return auth, nil
}

// sshExec runs cmdStr over an established SSH client and returns its output.
type sshOutput struct{ buf bytes.Buffer }

func (o *sshOutput) Write(p []byte) (int, error) {
	if len(p) > (4<<20)-o.buf.Len() {
		return 0, fmt.Errorf("ssh output limit exceeded")
	}
	return o.buf.Write(p)
}
func (o *sshOutput) String() string { return o.buf.String() }
func resolveSSHPath(workDir, p string) string {
	if workDir == "" || p == "" || path.IsAbs(p) {
		return p
	}
	return path.Join(workDir, p)
}

func sshExecWithState(ctx context.Context, st *sshHandleState, cmdStr string) (*ExecResult, error) {
	var prefix strings.Builder
	if len(st.env) > 0 {
		keys := make([]string, 0, len(st.env))
		for k := range st.env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			prefix.WriteString("export ")
			prefix.WriteString(k)
			prefix.WriteByte('=')
			prefix.WriteString(shellQuote(st.env[k]))
			prefix.WriteString("; ")
		}
	}
	if st.workDir != "" {
		prefix.WriteString("cd ")
		prefix.WriteString(shellQuote(st.workDir))
		prefix.WriteString(" && ")
	}
	return sshExec(ctx, st.client, prefix.String()+cmdStr)
}

func sshExec(ctx context.Context, client *ssh.Client, cmdStr string) (*ExecResult, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh new session: %w", err)
	}
	defer sess.Close()

	var stdout, stderr sshOutput
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	start := time.Now()
	errCh := make(chan error, 1)
	go func() { errCh <- sess.Run(cmdStr) }()

	exitCode := 0
	select {
	case err := <-errCh:
		if err != nil {
			if exitErr, ok := err.(*ssh.ExitError); ok {
				exitCode = exitErr.ExitStatus()
			} else {
				return nil, fmt.Errorf("ssh exec: %w", err)
			}
		}
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return nil, ctx.Err()
	}

	return &ExecResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
		Duration: time.Since(start).Milliseconds(),
	}, nil
}

// sshRead reads a file at path over an established SSH client.
func sshRead(ctx context.Context, client *ssh.Client, path string) ([]byte, error) {
	res, err := sshExec(ctx, client, "cat "+shellQuote(path))
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("ssh read %s failed: %s", path, res.Stderr)
	}
	return []byte(res.Stdout), nil
}

// sshWrite writes content to path over an established SSH client.
func sshWrite(ctx context.Context, client *ssh.Client, path string, content []byte) error {
	sess, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("ssh new session: %w", err)
	}
	defer sess.Close()

	sess.Stdin = bytes.NewReader(content)
	cmd := "cat > " + shellQuote(path)
	errCh := make(chan error, 1)
	go func() { errCh <- sess.Run(cmd) }()
	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("ssh write %s: %w", path, err)
		}
		return nil
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return ctx.Err()
	}
}

// sshAlive reports whether the SSH client's keepalive request succeeds.
func sshAlive(client *ssh.Client) bool {
	_, _, err := client.SendRequest("keepalive@sandclave", true, nil)
	return err == nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
