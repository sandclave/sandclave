package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestStudioDefaults(t *testing.T) {
	for platform, want := range map[string]string{"linux": "gvisor", "darwin": "microsandbox", "windows": "microsandbox"} {
		var c Config
		studioDefaults(&c, platform)
		p := c.Profiles.Shell["studio"]
		if c.Runtime.Sandbox.ProviderName() != want || p.Network != "public" || c.Environments[p.Environment].Image != StudioAlpine {
			t.Fatalf("wrong defaults for %s", platform)
		}
	}
	var c Config
	c.Runtime.Sandbox.Provider = "remote"
	studioDefaults(&c, "windows")
	if c.Runtime.Sandbox.Provider != "remote" || len(c.Profiles.Shell) != 0 {
		t.Fatal("overrode the remote runner")
	}
	c.Runtime.Sandbox.Provider = "gvisor"
	c.Profiles.Shell = map[string]ShellProfile{"private": {Network: "none"}}
	studioDefaults(&c, "darwin")
	if c.Runtime.Sandbox.Provider != "gvisor" || len(c.Profiles.Shell) != 1 || c.Profiles.Shell["private"].Network != "none" {
		t.Fatal("overrode explicit settings")
	}
}

func TestStudioNixDefaults(t *testing.T) {
	for _, state := range []string{"", "enabled: true", "enabled: false"} {
		var c Config
		raw := "runtime:\n  sandbox:\n    nix:\n      deny_packages: [git]\n      " + state + "\n"
		if err := yaml.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatal(err)
		}
		nix := &c.Runtime.Sandbox.Nix
		c.Environments = map[string]Environment{"studio": {Image: StudioAlpine}}
		studioDefaults(&c, "linux")
		out, err := yaml.Marshal(nix)
		if err != nil {
			t.Fatal(err)
		}
		var saved NixConfig
		if err := yaml.Unmarshal(out, &saved); err != nil {
			t.Fatal(err)
		}
		if (saved.Enabled == nil) != (state == "") || (saved.Enabled != nil && *saved.Enabled != (state == "enabled: true")) ||
			len(saved.DenyPackages) != 1 || saved.DenyPackages[0] != "git" || saved.AllowSourceBuild {
			t.Fatalf("unexpected Studio package settings for %q: %s", state, out)
		}
	}
}
