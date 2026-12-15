package looptest

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

func TestStarterExamples(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "ts-loop-starter")

	// 1. Two-turn echo scenario passes via looptest.
	echoPath := filepath.Join(root, "scenarios", "echo.yaml")
	echoBytes, err := os.ReadFile(echoPath)
	if err != nil {
		t.Fatalf("read echo.yaml: %v", err)
	}
	sc, err := LoadFile(echoPath, echoBytes)
	if err != nil {
		t.Fatalf("LoadFile echo.yaml: %v", err)
	}
	res, err := RunWithResult(context.Background(), sc)
	if err != nil || !res.OK {
		t.Fatalf("echo starter failed: err=%v res=%+v", err, res)
	}

	// 2. Multi-file bundle resolves and compiles cleanly under QuickJS-NG + StripTS.
	read := func(rel string) string {
		b, rerr := os.ReadFile(filepath.Join(root, rel))
		if rerr != nil {
			t.Fatalf("read %s: %v", rel, rerr)
		}
		return string(b)
	}
	bundle := map[string]string{
		"guards.ts":         read(filepath.Join("src", "guards.ts")),
		"bundle/helpers.ts": read(filepath.Join("src", "bundle", "helpers.ts")),
		"bundle/loop.ts":    read(filepath.Join("src", "bundle", "loop.ts")),
	}
	resolved, err := scriptpkg.ResolveBundle(bundle, "bundle/loop.ts", nil)
	if err != nil {
		t.Fatalf("ResolveBundle starter: %v", err)
	}
	if err := vm.CompileCheck("starter-bundle", resolved); err != nil {
		t.Fatalf("vm.CompileCheck starter: %v", err)
	}
}
