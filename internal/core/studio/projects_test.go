package studio

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
)

func TestWorkspaceMultiFileAndSpawnConfigDir(t *testing.T) {
	dir := t.TempDir()
	sys := "models:\n  default:\n    provider: openai\n    model: gpt-4o-mini\n"
	if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte(sys), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws := NewWorkspace(dir, "", "", cfg, nil)

	files := map[string]string{
		"lib/util.ts": "// af-prelude-version: 2\nexport const X = 1;\n",
		"main.ts":     "// af-prelude-version: 2\nimport { X } from './lib/util';\nfunction loop() { return X; }\n",
	}
	f, err := ws.SaveWithFiles("worker", true, config.Agent{
		Project:      "alpha",
		Model:        "default",
		Capabilities: []string{"llm.chat"},
	}, "", files, "main.ts", "You are a worker.", 0, false)
	if err != nil {
		t.Fatalf("SaveWithFiles spawn: %v", err)
	}
	if f.LoopMode != "dir" || f.LoopEntry != "main.ts" || !f.Spawn {
		t.Fatalf("unexpected AgentFiles: %+v", f)
	}
	if !ws.PersistedFor("worker", true) {
		t.Fatal("expected PersistedFor(worker, true) = true")
	}
	a, _, loadedFiles, entry, instr, _, err := ws.LoadFor("worker", true)
	if err != nil {
		t.Fatalf("LoadFor: %v", err)
	}
	if a.Project != "alpha" || entry != "main.ts" || len(loadedFiles) != 2 || instr != "You are a worker." {
		t.Fatalf("unexpected LoadFor: project=%q entry=%q files=%d instr=%q", a.Project, entry, len(loadedFiles), instr)
	}

	// Switch from multi-file directory back to single file.
	f2, err := ws.SaveWithFiles("worker", true, a, "// af-prelude-version: 2\nfunction loop() {}\n", nil, "", "", 0, false)
	if err != nil {
		t.Fatalf("SaveWithFiles single: %v", err)
	}
	if f2.LoopMode != "file" {
		t.Fatalf("expected LoopMode=file, got %q", f2.LoopMode)
	}

	removed, err := ws.RemoveFor("worker", true, false)
	if err != nil || len(removed) == 0 {
		t.Fatalf("RemoveFor: removed=%v err=%v", removed, err)
	}
	if ws.PersistedFor("worker", true) {
		t.Fatal("expected PersistedFor(worker, true) = false after RemoveFor")
	}
}

func TestProjectStoreCRUD(t *testing.T) {
	store := NewProjectStore(filepath.Join(t.TempDir(), "projects.yaml"))
	if list, err := store.List(); err != nil || len(list) != 0 {
		t.Fatalf("initial List = (%v, %v)", list, err)
	}
	p, err := store.Put(Project{Name: "team-a", Description: "Multi-loop", Packages: []string{"shared"}})
	if err != nil || p.UpdatedAt == 0 {
		t.Fatalf("Put: (%+v, %v)", p, err)
	}
	got, err := store.Get("team-a")
	if err != nil || got.Description != "Multi-loop" {
		t.Fatalf("Get: (%+v, %v)", got, err)
	}
	if err := store.Delete("team-a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get("team-a"); err != ErrProjectNotFound {
		t.Fatalf("expected ErrProjectNotFound, got %v", err)
	}
}
