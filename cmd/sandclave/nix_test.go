package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
)

func TestSandboxNixDetection(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nix")
	nova := filepath.Join(dir, "nova-nix")
	if runtime.GOOS == "windows" {
		bin += ".exe"
		nova += ".exe"
	}
	// A real subprocess exercises PATH lookup, failures and the cached probe
	// on every supported OS without requiring Nix or a network connection.
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(`package main
import "os"
func main() {
	if len(os.Args) != 2 || os.Args[1] != "--version" || os.Getenv("TEST_NIX_BROKEN") == "1" { os.Exit(1) }
	println("test evaluator")
}`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("build evaluator: %v %s", err, out)
	}
	if err := os.Link(bin, nova); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("TEST_NIX_BROKEN", "")
	t.Setenv("SANDCLAVE_STUDIO_NOVA_NIX", nova)
	host := config.NixConfig{Backend: "nix", StoreDir: dir}
	for _, managed := range []bool{false, true} {
		eng, err := sandboxNixEngine(host, t.TempDir(), managed, nil)
		if err != nil || eng == nil || eng.EffectiveBackend() != "nix" || eng.Version() != "test evaluator" {
			t.Fatalf("host Nix (Studio %v): %v", managed, err)
		}
	}
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		name string
		n    config.NixConfig
		want string
	}{
		{"available", host, "PASS"},
		{"missing store", config.NixConfig{Backend: "nix", StoreDir: missing}, "SKIP"},
		{"missing binary", config.NixConfig{NixBin: missing}, "SKIP"},
		{"explicit on", config.NixConfig{Enabled: new(true), NixBin: missing}, "WARN"},
		{"explicit off", config.NixConfig{Enabled: new(false), Backend: "nix", StoreDir: dir}, "SKIP"},
		{"nova without store", config.NixConfig{NixBin: nova, StoreDir: missing}, "PASS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scratch := t.TempDir()
			var status string
			doctorNix(tc.n, scratch, func(s, _, _ string) { status = s })
			if status != tc.want {
				t.Fatalf("doctor status %q, want %q", status, tc.want)
			}
			if status == "SKIP" {
				if _, err := os.Stat(filepath.Join(scratch, "nix-profiles")); !os.IsNotExist(err) {
					t.Error("created an unused cache")
				}
			}
		})
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Setenv("PATH", "")
		eng, err := sandboxNixEngine(config.NixConfig{StoreDir: missing}, t.TempDir(), true, nil)
		if err != nil || eng == nil || eng.EffectiveBackend() != "nova-nix" {
			t.Fatalf("bundled evaluator: %v", err)
		}
	}
	t.Setenv("TEST_NIX_BROKEN", "1")
	host.NixBin = bin
	if eng, err := sandboxNixEngine(host, t.TempDir(), false, nil); eng != nil || err == nil || !strings.Contains(err.Error(), "--version") {
		t.Fatalf("accepted broken evaluator: %v", err)
	}
	host.Enabled = new(false)
	if eng, err := sandboxNixEngine(host, t.TempDir(), true, nil); eng != nil || err != nil {
		t.Fatalf("explicit false: %v", err)
	}
	host.Enabled = new(true)
	if eng, err := sandboxNixEngine(host, t.TempDir(), false, nil); eng == nil || err != nil || eng.Available() == nil {
		t.Fatalf("explicit true: %v", err)
	}
}
