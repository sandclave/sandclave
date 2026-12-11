package adminapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/vm"
)

func TestHostProjectsSpawnAndMultiFileLoop(t *testing.T) {
	fx := newStudioFixture(t)
	fx.ui.deps.Projects = studio.NewProjectStore(filepath.Join(fx.dir, "projects.yaml"))
	fx.ui.deps.BuildSpawnProfile = func(name string, p config.SpawnProfile) (*supervisor.SpawnTemplate, error) {
		return &supervisor.SpawnTemplate{
			Name:     name,
			LoopFile: p.Loop,
			Handlers: map[string]session.OpHandler{},
		}, nil
	}

	// 1. Create a project.
	rec := do(t, fx.ui.API(), "POST", "/admin/api/studio/projects", map[string]any{
		"name":        "team-alpha",
		"description": "Multi-loop project",
		"packages":    []string{"shared"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create project: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Save a spawn profile with multi-file loop belonging to team-alpha.
	prelude := fmt.Sprintf("// af-prelude-version: %d\n", vm.PreludeVersion)
	rec = do(t, fx.ui.API(), "PUT", "/admin/api/studio/agents/worker", map[string]any{
		"agent_yaml": "loop: ./loops/spawn-worker\ncapabilities: [llm.chat]\n",
		"spawn":      true,
		"project":    "team-alpha",
		"persist":    true,
		"loop_entry": "main.ts",
		"loop_files": map[string]string{
			"lib/helper.ts": prelude + "export function val() { return 1; }\n",
			"main.ts":       prelude + "import { val } from './lib/helper';\nfunction loop() { return val(); }\n",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put spawn profile: %d %s", rec.Code, rec.Body.String())
	}

	// 3. List projects and verify spawn_profiles membership.
	rec = do(t, fx.ui.API(), "GET", "/admin/api/studio/projects/team-alpha", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get project: %d %s", rec.Code, rec.Body.String())
	}
	var gotProj struct {
		OK      bool              `json:"ok"`
		Project studioProjectView `json:"project"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &gotProj)
	if len(gotProj.Project.SpawnProfiles) != 1 || gotProj.Project.SpawnProfiles[0] != "worker" {
		t.Fatalf("expected worker in project spawn_profiles, got %+v", gotProj.Project)
	}

	// 4. GET spawn profile with ?spawn=true returns loop_files & loop_mode=dir.
	rec = do(t, fx.ui.API(), "GET", "/admin/api/studio/agents/worker?spawn=true", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get spawn profile: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"loop_mode":"dir"`) || !strings.Contains(rec.Body.String(), `"lib/helper.ts"`) {
		t.Fatalf("expected multi-file spawn response, got %s", rec.Body.String())
	}

	// 5. Delete spawn profile & project.
	rec = do(t, fx.ui.API(), "DELETE", "/admin/api/studio/agents/worker?spawn=true&persist=true", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete spawn profile: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, fx.ui.API(), "DELETE", "/admin/api/studio/projects/team-alpha", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete project: %d %s", rec.Code, rec.Body.String())
	}
}

func TestCellProjectsSpawnAndMultiFileBundle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = cellStore.Close() })

	sup := supervisor.New(map[string]*supervisor.AgentDef{}, gateway.NewRegistry(log), pool.New(1), nil, log)
	sup.Start(ctx)

	ui := New(Deps{
		Agents:   sup,
		Cells:    cellStore,
		CellsCfg: config.CellsConfig{Enabled: true},
		BuildCellAgentBundle: func(_ context.Context, cellID, name string, a config.Agent, loopSrc string, _ map[string]string, _, _ string) (*supervisor.AgentDef, error) {
			return &supervisor.AgentDef{
				Info:     &session.Info{Name: cells.Qualify(cellID, name)},
				LoopSrc:  loopSrc,
				Handlers: map[string]session.OpHandler{},
			}, nil
		},
		BuildCellSpawnProfile: func(_ context.Context, cellID, name string, _ config.SpawnProfile, loopSrc string, _ map[string]string, _, _ string) (*supervisor.SpawnTemplate, error) {
			return &supervisor.SpawnTemplate{
				Name:     cells.Qualify(cellID, name),
				LoopSrc:  loopSrc,
				Handlers: map[string]session.OpHandler{},
			}, nil
		},
	})

	// Create cell + token.
	cr := do(t, ui.API(), "POST", "/admin/api/cells", map[string]any{"id": "c1"})
	if cr.Code != http.StatusCreated {
		t.Fatalf("create cell: %d %s", cr.Code, cr.Body.String())
	}
	var crBody struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(cr.Body.Bytes(), &crBody)
	cellDo := func(method, path string, body any) int {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, path, rdr)
		req = req.WithContext(metrics.WithCellID(req.Context(), "c1"))
		req.Header.Set("Authorization", "Bearer "+crBody.Token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		ui.API().ServeHTTP(rec, req)
		return rec.Code
	}

	if code := cellDo("POST", "/admin/api/studio/projects", map[string]any{"name": "p1"}); code != http.StatusOK {
		t.Fatalf("cell create project = %d", code)
	}
	prelude := fmt.Sprintf("// af-prelude-version: %d\n", vm.PreludeVersion)
	if code := cellDo("PUT", "/admin/api/studio/agents/sub", map[string]any{
		"agent_yaml": "loop: ./sub.ts\ncapabilities: [llm.chat]\n",
		"spawn":      true,
		"project":    "p1",
		"loop_entry": "main.ts",
		"loop_files": map[string]string{
			"util.ts": prelude + "export const N = 2;\n",
			"main.ts": prelude + "import { N } from './util';\nfunction loop() { return N; }\n",
		},
	}); code != http.StatusOK {
		t.Fatalf("cell put spawn profile = %d", code)
	}
	if code := cellDo("DELETE", "/admin/api/studio/projects/p1", nil); code != http.StatusOK {
		t.Fatalf("cell delete project = %d", code)
	}
	rec, err := cellStore.GetAgent(ctx, "c1", "sub")
	if err != nil || rec.Project != "" || !rec.Spawn {
		t.Fatalf("expected unassigned spawn agent after project delete, got (%+v, %v)", rec, err)
	}
}
