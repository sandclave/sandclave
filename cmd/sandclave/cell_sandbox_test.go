package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shelljobs"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/core/tools"
	"github.com/sandclave/sandclave/internal/drivers/llm"
)

func TestResolveTenantSandboxPolicyCellRouting(t *testing.T) {
	ctx := context.Background()
	st, err := cells.Open("sqlite://" + filepath.Join(t.TempDir(), "cells-pol.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	defer st.Close()

	if _, err := st.CreateCell(ctx, cells.Cell{ID: "u_free", Plan: "free"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCell(ctx, cells.Cell{ID: "u_pro", Plan: "pro"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCell(ctx, cells.Cell{ID: "u_vip", Plan: "free", WorkerLabels: []string{"tier:vip"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCell(ctx, cells.Cell{ID: "u_susp", Plan: "pro", Status: cells.StatusSuspended}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Profiles: config.Profiles{
			Shell: map[string]config.ShellProfile{
				"sandbox": {Provider: "sandbox", Environment: "py"},
				"private": {Provider: "sandbox", Environment: "host-only"},
			},
		},
		Runtime: config.Runtime{
			Sandbox: config.SandboxConfig{Provider: "remote"},
			Cells: config.CellsConfig{
				Enabled:             true,
				SharedShellProfiles: []string{"sandbox"},
				DefaultWorkerLabels: []string{"tier:default"},
				PlanWorkerLabels: map[string][]string{
					"free": {"tier:low"},
					"pro":  {"tier:high"},
				},
			},
		},
	}

	d := sandboxWiringDeps{cfg: cfg, cellsStore: st}

	polFree, err := resolveTenantSandboxPolicy(ctx, d, "cell:u_free", "")
	if err != nil {
		t.Fatalf("u_free: %v", err)
	}
	if !reflect.DeepEqual(polFree.WorkerLabels, []string{"tier:low"}) {
		t.Fatalf("u_free labels = %v, want [tier:low]", polFree.WorkerLabels)
	}
	if !reflect.DeepEqual(polFree.AllowedEnvironments, []string{"py"}) {
		t.Fatalf("u_free allowed envs = %v, want [py]", polFree.AllowedEnvironments)
	}

	polPro, err := resolveTenantSandboxPolicy(ctx, d, "cell:u_pro", "")
	if err != nil {
		t.Fatalf("u_pro: %v", err)
	}
	if !reflect.DeepEqual(polPro.WorkerLabels, []string{"tier:high"}) {
		t.Fatalf("u_pro labels = %v, want [tier:high]", polPro.WorkerLabels)
	}

	// Explicit cell.WorkerLabels overrides plan_worker_labels.
	polVIP, err := resolveTenantSandboxPolicy(ctx, d, "cell:u_vip", "")
	if err != nil {
		t.Fatalf("u_vip: %v", err)
	}
	if !reflect.DeepEqual(polVIP.WorkerLabels, []string{"tier:vip"}) {
		t.Fatalf("u_vip labels = %v, want [tier:vip]", polVIP.WorkerLabels)
	}

	// Suspended and missing cells fail closed.
	if _, err := resolveTenantSandboxPolicy(ctx, d, "cell:u_susp", ""); err == nil || !strings.Contains(err.Error(), "suspended") {
		t.Fatalf("expected suspended cell error, got %v", err)
	}
	if _, err := resolveTenantSandboxPolicy(ctx, d, "cell:missing", ""); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("expected missing cell error, got %v", err)
	}
}

func TestBuildCellAgentDefShellWiring(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	newWiring := func(shared []string) *agentWiring {
		cfg := &config.Config{
			Profiles: config.Profiles{
				Shell: map[string]config.ShellProfile{
					"sandbox": {Provider: "sandbox", Environment: "py", Labels: []string{"kvm"}},
					"private": {Provider: "sandbox", Environment: "py"},
				},
			},
			Runtime: config.Runtime{
				Sandbox: config.SandboxConfig{Provider: "remote"},
				Cells: config.CellsConfig{
					Enabled:             true,
					SharedModels:        []string{"default"},
					SharedShellProfiles: shared,
					DefaultShellProfile: func() string {
						if len(shared) > 0 {
							return shared[0]
						}
						return ""
					}(),
				},
			},
		}
		return &agentWiring{
			cfg:         cfg,
			llmMgr:      llm.NewManager(nil, log),
			toolReg:     tools.NewRegistry(),
			shellFront:  &shellops.Front{},
			limitEgress: func(h session.OpHandler) session.OpHandler { return h },
			log:         log,
		}
	}

	// When shared_shell_profiles is empty, shell.exec is stripped.
	wDisabled := newWiring(nil)
	defDisabled, err := wDisabled.buildCellAgentDef(ctx, "c1", "coder", config.Agent{
		Model:        "default",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"llm.chat", "shell.exec", "net.ssh"},
	}, "// af-prelude-version: 2\nfunction loop() {}", "")
	if err != nil {
		t.Fatalf("buildCellAgentDef disabled: %v", err)
	}
	if defDisabled.Capabilities["shell.exec"] || defDisabled.Capabilities["net.ssh"] {
		t.Fatalf("expected shell.exec and net.ssh stripped, got %+v", defDisabled.Capabilities)
	}
	if _, ok := defDisabled.Handlers["shell.run"]; ok {
		t.Fatal("expected shell.run handler absent when cell sandbox is disabled")
	}

	// When shared_shell_profiles is configured, shell.exec + DefaultShellProfile are wired, while net.ssh stays stripped.
	wEnabled := newWiring([]string{"sandbox"})
	defEnabled, err := wEnabled.buildCellAgentDef(ctx, "c1", "coder", config.Agent{
		Model:        "default",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"llm.chat", "shell.exec", "net.ssh"},
	}, "// af-prelude-version: 2\nfunction loop() {}", "")
	if err != nil {
		t.Fatalf("buildCellAgentDef enabled: %v", err)
	}
	if !defEnabled.Capabilities["shell.exec"] || defEnabled.Capabilities["net.ssh"] {
		t.Fatalf("expected shell.exec=true and net.ssh=false, got %+v", defEnabled.Capabilities)
	}
	if _, ok := defEnabled.Handlers["shell.run"]; !ok {
		t.Fatal("expected shell.run handler wired when cell sandbox is enabled")
	}
	if defEnabled.Info.Shell == nil || defEnabled.Info.Shell["environment"] != "py" {
		t.Fatalf("expected Info.Shell bound to sandbox profile, got %+v", defEnabled.Info.Shell)
	}

	// Unshared shell profile is rejected.
	if _, err := wEnabled.buildCellAgentDef(ctx, "c1", "coder", config.Agent{
		Model:        "default",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Shell:        "private",
		Capabilities: []string{"llm.chat", "shell.exec"},
	}, "// af-prelude-version: 2\nfunction loop() {}", ""); err == nil || !strings.Contains(err.Error(), "unshared shell profile") {
		t.Fatalf("expected unshared shell profile error, got %v", err)
	}
}

func TestShellProfileMapAndEffectiveInfo(t *testing.T) {
	cfg := &config.Config{
		Runtime: config.Runtime{
			Sandbox: config.SandboxConfig{
				Timeout:              "45s",
				MaxTimeout:           "5m",
				BackgroundMaxTimeout: "30m",
			},
		},
		Profiles: config.Profiles{
			Shell: map[string]config.ShellProfile{
				"default_t": {Provider: "sandbox", Environment: "alpine"},
				"capped_t":  {Provider: "sandbox", Environment: "alpine", Timeout: "10m"},
			},
		},
	}

	svc := shelljobs.New(shelljobs.Config{
		Timeout:              cfg.Runtime.Sandbox.JobTimeout(),
		MaxTimeout:           cfg.Runtime.Sandbox.JobMaxTimeout(),
		BackgroundMaxTimeout: cfg.Runtime.Sandbox.BackgroundTimeout(),
	}, nil, nil, nil, nil, nil)

	defRaw := shellProfileMap(cfg, "default_t")
	if _, hasOld := defRaw["timeout_seconds"]; hasOld {
		t.Fatalf("did not expect workaround timeout_seconds key in %+v", defRaw)
	}
	if defRaw["timeout"] != time.Duration(0) {
		t.Fatalf("expected unset profile timeout to remain 0 so manifest precedence works, got %v", defRaw["timeout"])
	}
	def := svc.EffectiveShellInfo(context.Background(), "", "agent:a", defRaw)
	if def["timeout"] != float64(45) || def["max_timeout"] != float64(300) || def["background_max_timeout"] != float64(1800) {
		t.Fatalf("default_t timeouts = %+v; want 45, 300, 1800", def)
	}

	cappedRaw := shellProfileMap(cfg, "capped_t")
	capped := svc.EffectiveShellInfo(context.Background(), "", "agent:a", cappedRaw)
	if capped["timeout"] != float64(300) || capped["max_timeout"] != float64(300) {
		t.Fatalf("capped_t timeouts = %+v; want 300, 300", capped)
	}
}
