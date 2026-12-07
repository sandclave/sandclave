package script

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCompileCacheAndRuntimeTimeout(t *testing.T) {
	src := `export function spin(): void { while (true) {} }`
	p1, err := Compile("spin.ts", src, true)
	if err != nil {
		t.Fatalf("Compile 1: %v", err)
	}
	p2, err := Compile("spin.ts", src, true)
	if err != nil {
		t.Fatalf("Compile 2: %v", err)
	}
	if p1 != p2 {
		t.Fatal("expected Compile cache hit to return identical *Program pointer")
	}

	rt, err := NewRuntime(RuntimeOptions{MaxCallStack: 64})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Close()

	if _, err := rt.Eval(context.Background(), "@module", `var module = { exports: {} }; var exports = module.exports;`); err != nil {
		t.Fatal(err)
	}
	if _, err := RunWithTimeout(context.Background(), rt, time.Second, func(callCtx context.Context) (string, error) {
		return rt.RunProgram(callCtx, p1)
	}); err != nil {
		t.Fatalf("load program: %v", err)
	}

	_, err = RunWithTimeout(context.Background(), rt, 30*time.Millisecond, func(callCtx context.Context) (string, error) {
		return rt.Eval(callCtx, "@call", `exports.spin()`)
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on infinite loop, got %v", err)
	}
}

func TestStackDepthBound(t *testing.T) {
	rt, err := NewRuntime(RuntimeOptions{MaxCallStack: 16})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Close()

	_, err = RunWithTimeout(context.Background(), rt, time.Second, func(callCtx context.Context) (string, error) {
		return rt.Eval(callCtx, "@stack", `function r(n) { return r(n + 1); } r(0);`)
	})
	if err == nil {
		t.Fatal("expected stack overflow error, got nil")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "stack") {
		t.Fatalf("expected stack overflow error, got %T: %v", err, err)
	}
}
