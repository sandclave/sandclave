package configstore

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfigStoreSeedPublishMaterializeAndWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "system.yaml"), []byte("version: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "profiles"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "profiles", "helper.yaml"), []byte("name: helper\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(t.TempDir(), "cfg.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetPollInterval(20 * time.Millisecond)

	ep1, seeded, err := st.SeedFromSource(ctx, "", srcDir)
	if err != nil || !seeded || ep1 == "" {
		t.Fatalf("seed failed: ep=%q seeded=%v err=%v", ep1, seeded, err)
	}
	// Second seed must be a no-op returning existing epoch.
	ep1Again, seededAgain, err := st.SeedFromSource(ctx, "", srcDir)
	if err != nil || seededAgain || ep1Again != ep1 {
		t.Fatalf("second seed mismatch: ep=%q seeded=%v err=%v", ep1Again, seededAgain, err)
	}

	// Materialize into an ephemeral cache directory.
	cacheDir := t.TempDir()
	isDir, _, matEp, err := st.Materialize(ctx, "", cacheDir)
	if err != nil || !isDir || matEp != ep1 {
		t.Fatalf("materialize failed: isDir=%v ep=%q err=%v", isDir, matEp, err)
	}
	if got, err := os.ReadFile(filepath.Join(cacheDir, "profiles", "helper.yaml")); err != nil || string(got) != "name: helper\n" {
		t.Fatalf("materialized helper.yaml = %q err=%v", string(got), err)
	}

	// Start watcher and publish a second revision updating files and deleting helper.yaml.
	epCh := make(chan string, 4)
	go st.Watch(ctx, ep1, func(ep string) {
		epCh <- ep
	})

	_ = os.Remove(filepath.Join(srcDir, "profiles", "helper.yaml"))
	if err := os.WriteFile(filepath.Join(srcDir, "channels.yaml"), []byte("channels: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ep2, err := st.PublishFromDir(ctx, srcDir, "", "studio", "update channels")
	if err != nil || ep2 == ep1 {
		t.Fatalf("publish ep2 failed: ep2=%q ep1=%q err=%v", ep2, ep1, err)
	}

	select {
	case got := <-epCh:
		if got != ep2 {
			t.Fatalf("watch saw %q, want %q", got, ep2)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch timed out waiting for ep2")
	}

	// Materialize ep2 and confirm stale helper.yaml was removed.
	if _, _, _, err := st.Materialize(ctx, ep2, cacheDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "profiles", "helper.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected stale helper.yaml removed, err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(cacheDir, "channels.yaml")); err != nil || string(got) != "channels: []\n" {
		t.Fatalf("materialized channels.yaml = %q err=%v", string(got), err)
	}
}

func TestPublishFileBundlesSiblingAssetDirsAndPreservesEntryFile(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	cfgFile := filepath.Join(srcDir, "sandclave.yaml")
	if err := os.WriteFile(cfgFile, []byte("version: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "loops"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "loops", "bot.ts"), []byte("// af-prelude-version: 2\nexport {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "prompts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "prompts", "bot.md"), []byte("be brief\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := Open(filepath.Join(t.TempDir(), "cfg.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ep, err := st.PublishFile(ctx, cfgFile, "cli", "bundle single file")
	if err != nil {
		t.Fatalf("PublishFile: %v", err)
	}

	cacheDir := t.TempDir()
	isDir, entryPath, _, err := st.Materialize(ctx, ep, cacheDir)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if isDir {
		t.Fatal("expected single-file layout (isDir=false)")
	}
	if entryPath != filepath.Join(cacheDir, "sandclave.yaml") {
		t.Fatalf("entryPath = %q", entryPath)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "loops", "bot.ts")); err != nil {
		t.Fatalf("expected sibling loop materialized: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "prompts", "bot.md")); err != nil {
		t.Fatalf("expected sibling prompt materialized: %v", err)
	}
}
