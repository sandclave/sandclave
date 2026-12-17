package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sandclave/sandclave/internal/builtins"
	"github.com/sandclave/sandclave/internal/looptest"
	"github.com/sandclave/sandclave/internal/scriptpkg"
)

// Only agent-bound scenarios consult local configuration. Plain loop files
// remain portable and can be run without a deployment.
func bindScenario(sc *looptest.Scenario, path, cfgPath, name string, stderr io.Writer) error {
	if sc.LoopSource != "" {
		return fmt.Errorf("remove loop_source to test a configured agent")
	}
	if name == "" {
		name = sc.Agent
	}
	if sc.Agent != "" && sc.Agent != name {
		return fmt.Errorf("scenario agent %q differs from -agent %q", sc.Agent, name)
	}
	if cfgPath == "" {
		dir := filepath.Dir(filepath.Clean(path))
		if filepath.Base(dir) == name && filepath.Base(filepath.Dir(dir)) == "scenarios" {
			dir = filepath.Dir(dir)
		}
		if filepath.Base(dir) == "scenarios" {
			cfgPath = filepath.Dir(dir)
		}
	}
	cfg, _, err := loadConfigForCLI(cfgPath, stderr)
	if err != nil {
		return err
	}
	a, ok := cfg.Agents[name]
	if !ok {
		return fmt.Errorf("unknown agent %q", name)
	}
	if sc.Loop != "" {
		fmt.Fprintf(stderr, "using configured loop %s instead of %s\n", a.Loop, sc.Loop)
	}
	sc.Agent, sc.Loop = name, a.Loop
	if len(sc.Packages) > 0 {
		return fmt.Errorf("remove packages to use the configured agent's packages")
	}
	sc.Packages = cfg.Packages
	builtins.Register()
	scriptpkg.SetPluginDir(cfg.Plugins.Dir)
	if sc.Model == "" {
		sc.Model = a.Model
	}
	if sc.Safety == "" && (a.Safety == "default" || a.Safety == "none") {
		sc.Safety = a.Safety
	}
	if len(sc.Extras) == 0 {
		sc.Extras = a.Extras
	}
	if sc.Instructions == "" {
		if a.Instructions.Prompt != "" {
			sc.Instructions = cfg.Prompts[a.Instructions.Prompt].Content
		} else if a.Instructions.File != "" {
			b, err := os.ReadFile(a.Instructions.File)
			if err != nil {
				return err
			}
			sc.Instructions = string(b)
		}
	}
	return nil
}
