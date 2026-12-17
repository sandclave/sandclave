package config

import "testing"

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
