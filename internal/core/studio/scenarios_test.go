package studio

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestScenarioOwnershipAndRevision(t *testing.T) {
	dir := t.TempDir()
	ws := &Workspace{ConfigDir: dir}
	if _, err := ws.SaveScenario("echo", "../escape", "body", ""); err == nil {
		t.Fatal("path accepted")
	}
	saved, err := ws.SaveScenario("echo", "test", "one", "")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ws.SaveScenario("echo", "test", "two", saved.Revision)
	if err != nil {
		t.Fatal(err)
	}
	for _, rev := range []string{"", saved.Revision} {
		if _, err := ws.SaveScenario("echo", "test", "stale", rev); !errors.Is(err, ErrConflict) {
			t.Fatalf("conflict %v", err)
		}
	}
	path := filepath.Join(dir, "scenarios", "echo.yaml")
	if err := os.WriteFile(path, []byte("user-owned"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.SaveScenario("echo", "starter", "stale", ""); !errors.Is(err, ErrNotManaged) {
		t.Fatalf("unmanaged %v", err)
	}
	got, err := ws.Scenarios("echo")
	if err != nil || len(got) != 1 || got[0] != updated {
		t.Fatalf("%v %v", got, err)
	}
	if err := os.Symlink("echo", filepath.Join(dir, "scenarios", "other")); err == nil {
		if _, err := ws.SaveScenario("other", "test", "alias", updated.Revision); err == nil {
			t.Fatal("symlink write accepted")
		}
		if files, _ := ws.Scenarios("other"); len(files) != 0 {
			t.Fatal("symlink read accepted")
		}
	}
}
