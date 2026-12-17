package config

import "runtime"

// StudioAlpine is the Alpine 3.23.8 multi-architecture image index. Desktop
// ships the corresponding minimal filesystem for Linux.
const StudioAlpine = "docker.io/library/alpine:3.23.8@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"

// Set once by the dedicated desktop child, before the first configuration
// load. All subsequent reloads and draft validations need the same defaults.
var studioProcess bool

func EnableStudioDefaults() { studioProcess = true }

func studioDefaults(c *Config, platform string) {
	sb := &c.Runtime.Sandbox
	if sb.Provider == "" && (platform == "darwin" || platform == "windows") {
		sb.Provider = "microsandbox"
	}
	if sb.ProviderName() == "remote" || len(c.Profiles.Shell) > 0 || len(c.Environments) > 0 {
		return
	}
	c.Environments = map[string]Environment{"studio": {Image: StudioAlpine}}
	c.Profiles.Shell = map[string]ShellProfile{"studio": {Provider: "sandbox", Environment: "studio", Project: "workspace", Network: "public"}}
}

func applyStudioDefaults(c *Config) {
	if studioProcess {
		studioDefaults(c, runtime.GOOS)
	}
}
