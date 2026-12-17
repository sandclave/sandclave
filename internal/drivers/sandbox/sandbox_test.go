package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCappedKeepsTheHeadAndNeverBlocks(t *testing.T) {
	c := &capped{limit: 5}
	for _, chunk := range []string{"abc", "defg", "hij"} {
		if n, err := c.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatalf("Write(%q) = %d, %v; a capped stream must accept everything", chunk, n, err)
		}
	}
	if got := c.String(); got != "abcde" {
		t.Fatalf("kept %q, want the first five bytes", got)
	}
	if !c.wasTruncated() {
		t.Fatal("truncation was not reported")
	}
}

func TestCappedCutsOnACharacterBoundary(t *testing.T) {
	c := &capped{limit: 4}
	_, _ = c.Write([]byte("aé€")) // 1 + 2 + 3 bytes: the limit falls inside €
	if got := c.String(); got != "aé" {
		t.Fatalf("kept %q, want %q", got, "aé")
	}
}

func specFor(t *testing.T) Spec {
	t.Helper()
	root, ws := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "root"), 0o755); err != nil {
		t.Fatal(err)
	}
	return Spec{ID: "job-1", Command: "true", Rootfs: root, Workspace: ws}
}

func TestSpecValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Spec)
		want string
	}{
		{"bad id", func(s *Spec) { s.ID = "a/b" }, "not usable as a name"},
		{"empty command", func(s *Spec) { s.Command = "  " }, "empty command"},
		{"network", func(s *Spec) { s.Network = "host" }, "not supported yet"},
		{"rootfs", func(s *Spec) { s.Rootfs = "/nonexistent/rootfs" }, "root filesystem"},
		{"workspace", func(s *Spec) { s.Workspace = "relative" }, "absolute path"},
		{"mount", func(s *Spec) { s.Mount = "/" }, "mount point"},
		{"workdir escapes", func(s *Spec) { s.WorkDir = "../x" }, "inside the workspace"},
		{"workdir missing", func(s *Spec) { s.WorkDir = "nope" }, "does not exist"},
		{"bind", func(s *Spec) { s.Binds = []Bind{{Source: "rel", Dest: "/x"}} }, "bind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := specFor(t)
			tc.edit(&s)
			err := s.validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate() = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
	if err := specFor(t).validate(); err != nil {
		t.Fatalf("a plain spec was refused: %v", err)
	}
}

func TestBundleDescribesTheJob(t *testing.T) {
	s := specFor(t)
	if err := os.Mkdir(filepath.Join(s.Workspace, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.Command = "make test"
	s.WorkDir = "app"
	s.Env = map[string]string{"CI": "1", "PATH": "/custom"}
	s.Limits = Limits{PIDs: 64, TmpBytes: 1 << 20}
	s.Binds = []Bind{{Source: "/srv/data", Dest: "/data", ReadOnly: true}}

	dir := filepath.Join(t.TempDir(), "bundle")
	if err := writeBundle(dir, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got ociSpec
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	if want := []string{"/bin/sh", "-c", "make test"}; strings.Join(got.Process.Args, "|") != strings.Join(want, "|") {
		t.Errorf("args = %q, want %q", got.Process.Args, want)
	}
	if got.Process.Cwd != "/workspace/app" {
		t.Errorf("cwd = %q", got.Process.Cwd)
	}
	if !got.Root.Readonly || got.Root.Path != s.Rootfs {
		t.Errorf("root = %+v, want the rootfs read-only", got.Root)
	}
	if !got.Process.NoNewPrivileges {
		t.Error("noNewPrivileges is off")
	}
	env := strings.Join(got.Process.Env, "|")
	if env != "CI=1|HOME=/root|PATH=/custom" {
		t.Errorf("env = %q: the job's own PATH must win and HOME must be filled in", env)
	}
	mounts := map[string]ociMount{}
	for _, m := range got.Mounts {
		mounts[m.Destination] = m
	}
	if m := mounts["/workspace"]; m.Source != s.Workspace || !contains(m.Options, "rw") {
		t.Errorf("workspace mount = %+v", m)
	}
	if m := mounts["/data"]; m.Source != "/srv/data" || !contains(m.Options, "ro") {
		t.Errorf("extra bind = %+v", m)
	}
	for _, dest := range []string{"/tmp", "/root"} {
		if m := mounts[dest]; m.Type != "tmpfs" || !contains(m.Options, "size=1048576") {
			t.Errorf("%s = %+v, want a size-limited tmpfs", dest, m)
		}
	}
	var nproc uint64
	for _, r := range got.Process.Rlimits {
		if r.Type == "RLIMIT_NPROC" {
			nproc = r.Hard
		}
	}
	if nproc != 64 {
		t.Errorf("RLIMIT_NPROC = %d, want 64", nproc)
	}
	network := false
	for _, ns := range got.Linux.Namespaces {
		network = network || ns.Type == "network"
	}
	if !network {
		t.Error("the job shares the host's network namespace")
	}
}

func TestHomeFallsBackToTmpWithoutARootDirectory(t *testing.T) {
	s := specFor(t)
	if err := os.Remove(filepath.Join(s.Rootfs, "root")); err != nil {
		t.Fatal(err)
	}
	got := s.oci()
	if !contains(got.Process.Env, "HOME=/tmp") {
		t.Errorf("env = %q, want HOME=/tmp", got.Process.Env)
	}
	for _, m := range got.Mounts {
		if m.Destination == "/root" {
			t.Error("mounted a home directory the root filesystem does not have")
		}
	}
}

func TestScopeLimits(t *testing.T) {
	got := strings.Join(scopeLimits(Limits{MemoryBytes: 512 << 20, CPUs: 1.5, PIDs: 8}), " ")
	if want := "-p MemoryMax=536870912 -p MemorySwapMax=0 -p CPUQuota=150% -p TasksMax=128"; got != want {
		t.Errorf("scopeLimits = %q, want %q", got, want)
	}
	if got := scopeLimits(Limits{}); len(got) != 0 {
		t.Errorf("no limits asked for, got %q", got)
	}
}

func TestRunscGuestAndHostProcessLimits(t *testing.T) {
	for _, tc := range []struct{ guest, host int }{{0, 0}, {8, 128}, {512, 512}} {
		s := specFor(t)
		s.Limits = Limits{PIDs: tc.guest}
		cfg := s.oci()
		var hard, soft uint64
		for _, limit := range cfg.Process.Rlimits {
			if limit.Type == "RLIMIT_NPROC" {
				hard, soft = limit.Hard, limit.Soft
			}
		}
		if hard != uint64(tc.guest) || soft != uint64(tc.guest) {
			t.Errorf("guest PIDs %d: hard=%d soft=%d", tc.guest, hard, soft)
		}
		var tasks int64
		if r := cfg.Linux.Resources; r != nil && r.Pids != nil {
			tasks = r.Pids.Limit
		}
		if tasks != int64(tc.host) {
			t.Errorf("guest PIDs %d: host tasks=%d, want %d", tc.guest, tasks, tc.host)
		}
	}
}

func TestLauncherErrorReadsOnlyErrors(t *testing.T) {
	f := filepath.Join(t.TempDir(), "runsc.log")
	lines := `{"msg":"starting","level":"info"}
not json
{"msg":"running container: failed to load /bin/nosh","level":"error"}
{"msg":"later","level":"error"}
`
	if err := os.WriteFile(f, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := launcherError(f); got != "running container: failed to load /bin/nosh" {
		t.Errorf("launcherError = %q", got)
	}
	if got := launcherError(filepath.Join(t.TempDir(), "absent")); got != "" {
		t.Errorf("a missing log reported %q", got)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestBundlePublicNetworkIncludesNetNSAndResolvConf(t *testing.T) {
	s := specFor(t)
	netDir := t.TempDir()
	s.Network = "public"
	s.NetNSPath = filepath.Join(netDir, "netns")
	s.ResolvConf = filepath.Join(netDir, "resolv.conf")
	if err := s.validate(); err != nil {
		t.Fatalf("validate() with public network failed: %v", err)
	}
	got := s.oci()
	var netNS *ociNamespace
	for i := range got.Linux.Namespaces {
		if got.Linux.Namespaces[i].Type == "network" {
			netNS = &got.Linux.Namespaces[i]
			break
		}
	}
	if netNS == nil || netNS.Path != s.NetNSPath {
		t.Fatalf("network namespace = %+v, want path %q", netNS, s.NetNSPath)
	}
	var resolvMount *ociMount
	for i := range got.Mounts {
		if got.Mounts[i].Destination == "/etc/resolv.conf" {
			resolvMount = &got.Mounts[i]
			break
		}
	}
	if resolvMount == nil || resolvMount.Source != s.ResolvConf || !contains(resolvMount.Options, "ro") {
		t.Fatalf("resolv.conf mount = %+v, want read-only bind from %q", resolvMount, s.ResolvConf)
	}
}

func TestOCILinuxResourcesAndCgroupParsers(t *testing.T) {
	s := specFor(t)
	s.Limits = Limits{MemoryBytes: 256 << 20, CPUs: 1.5, PIDs: 256}
	got := s.oci()
	if got.Linux.Resources == nil || got.Linux.Resources.Memory == nil {
		t.Fatalf("expected Linux.Resources.Memory to be populated: %+v", got.Linux)
	}
	mem := got.Linux.Resources.Memory
	if mem.Limit != 256<<20 || mem.Swap != 256<<20 {
		t.Fatalf("memory/swap = (%d, %d), want (%d, %d)", mem.Limit, mem.Swap, 256<<20, 256<<20)
	}
	if mem.DisableOOMKiller == nil || *mem.DisableOOMKiller {
		t.Fatalf("DisableOOMKiller = %v, want false", mem.DisableOOMKiller)
	}
	if got.Linux.Resources.CPU == nil || got.Linux.Resources.CPU.Quota != 150000 || got.Linux.Resources.CPU.Period != 100000 {
		t.Fatalf("cpu resources = %+v, want quota=150000 period=100000", got.Linux.Resources.CPU)
	}
	if got.Linux.Resources.Pids == nil || got.Linux.Resources.Pids.Limit != 256 {
		t.Fatalf("pids resources = %+v, want 256", got.Linux.Resources.Pids)
	}

	if d := parseCgroupCPUStat("usage_usec 45250\nuser_usec 30000\n"); d != 45250*time.Microsecond {
		t.Fatalf("parseCgroupCPUStat = %v, want 45250µs", d)
	}
	if !parseCgroupOOMEvents("low 0\noom 0\noom_kill 2\n") {
		t.Fatal("expected parseCgroupOOMEvents=true on oom_kill 2")
	}
	if !parseCgroupOOMEvents("oom_group_kill 1\n") {
		t.Fatal("missing group OOM kill")
	}
	if parseCgroupOOMEvents("low 5\noom 1\noom_kill 0\n") {
		t.Fatal("allocation pressure alone did not kill a process")
	}
	if ms := DurationMS(1500 * time.Microsecond); ms != 2 {
		t.Fatalf("DurationMS(1500µs) = %d, want 2", ms)
	}
}

func TestSpecDirectArgvBypassesShell(t *testing.T) {
	s := specFor(t)
	s.Command = ""
	s.Argv = []string{"npx", "-y", "@modelcontextprotocol/server-memory"}
	if err := s.validate(); err != nil {
		t.Fatalf("validate() with direct Argv failed: %v", err)
	}
	got := s.oci()
	want := []string{"npx", "-y", "@modelcontextprotocol/server-memory"}
	if len(got.Process.Args) != len(want) {
		t.Fatalf("oci process args = %v, want %v", got.Process.Args, want)
	}
	for i := range want {
		if got.Process.Args[i] != want[i] {
			t.Fatalf("oci process args[%d] = %q, want %q", i, got.Process.Args[i], want[i])
		}
	}
}

func TestStudioGuestInitIsolatesJobEnvironment(t *testing.T) {
	s := specFor(t)
	s.Env = map[string]string{"LD_PRELOAD": "/workspace/lib.so", "GODEBUG": "inittrace=1"}
	s.Argv = []string{"echo", "a b"}
	if plain := s.oci().Process; plain.Capabilities != nil || plain.Args[0] != "echo" {
		t.Fatal("ordinary job was wrapped in a privileged init")
	}
	s.Network = "public"
	s.guestHelper = filepath.Join(t.TempDir(), "studio-net")
	got := s.oci()
	p := got.Process
	if !p.NoNewPrivileges || p.Capabilities == nil || strings.Join(p.Args, "|") != "/.studio-net|echo|a b" {
		t.Fatalf("unexpected init: %+v", p)
	}
	for _, entry := range p.Env {
		if !strings.HasPrefix(entry, "JOB_") {
			t.Errorf("workload variable active during setup: %q", entry)
		}
	}
	m := got.Mounts[len(got.Mounts)-1]
	if m.Source != s.guestHelper || m.Destination != p.Args[0] || !contains(m.Options, "ro") {
		t.Errorf("init must run from a trusted read-only bind: %+v", m)
	}
	for _, ns := range got.Linux.Namespaces {
		if ns.Type == "network" && ns.Path != "" {
			t.Errorf("unexpected host network namespace: %q", ns.Path)
		}
	}
}
