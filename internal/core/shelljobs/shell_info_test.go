package shelljobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func TestEffectiveShellInfo_TenantAwareAndSeconds(t *testing.T) {
	svc := New(Config{
		Timeout:              60 * time.Second,
		MaxTimeout:           10 * time.Minute,
		BackgroundMaxTimeout: 2 * time.Hour,
		Limits: sandbox.Limits{
			MemoryBytes: 1 << 30,
			PIDs:        512,
			CPUs:        2.0,
		},
	}, nil, nil, nil, nil, nil)

	svc.SetTenantPolicy(func(_ context.Context, userUUID, _ string) (TenantPolicy, error) {
		switch userUUID {
		case "pro":
			return TenantPolicy{
				MaxJobTimeout:       15 * time.Minute,
				MaxBgJobTimeout:     4 * time.Hour,
				MaxTaskMemoryBytes:  2 << 30,
				MaxMemoryBytes:      4 << 30,
				MaxJobCPUs:          4.0,
				MaxJobPIDs:          1024,
				MaxJobTmpBytes:      512 << 20,
				MaxJobOutputBytes:   1 << 20,
				WorkerLabels:        []string{"pool:pro"},
				AllowedEnvironments: []string{"alpine", "python"},
			}, nil
		case "free":
			return TenantPolicy{
				MaxJobTimeout:      30 * time.Second,
				MaxBgJobTimeout:    2 * time.Minute,
				MaxTaskMemoryBytes: 256 << 20,
				MaxJobCPUs:         0.5,
				MaxJobPIDs:         64,
			}, nil
		default:
			return TenantPolicy{}, errors.New("policy store unavailable")
		}
	})

	raw := map[string]any{
		"provider":     "sandbox",
		"environment":  "alpine",
		"timeout":      90 * time.Second,
		"memory_bytes": int64(512 << 20),
		"cpu_limit":    1.0,
		"labels":       []string{"region:local"},
	}

	pro := svc.EffectiveShellInfo(context.Background(), "pro", "user:pro", raw)
	if pro["timeout"] != float64(90) || pro["max_timeout"] != float64(900) || pro["background_max_timeout"] != float64(14400) {
		t.Fatalf("pro timeouts = %+v; want 90, 900, 14400", pro)
	}
	if pro["memory_bytes"] != int64(512<<20) || pro["cpu_limit"] != float64(1.0) || pro["pids"] != 1024 {
		t.Fatalf("pro limits = %+v; want 512MiB, 1.0 CPU, 1024 PIDs", pro)
	}
	allowed, _ := pro["allowed_environments"].([]string)
	if len(allowed) != 2 || allowed[0] != "alpine" {
		t.Fatalf("pro allowed_environments = %+v", pro["allowed_environments"])
	}

	free := svc.EffectiveShellInfo(context.Background(), "free", "user:free", raw)
	if free["timeout"] != float64(30) || free["max_timeout"] != float64(30) || free["background_max_timeout"] != float64(120) {
		t.Fatalf("free timeouts = %+v; want 30, 30, 120", free)
	}
	if free["memory_bytes"] != int64(256<<20) || free["cpu_limit"] != float64(0.5) || free["pids"] != 64 {
		t.Fatalf("free limits = %+v; want 256MiB, 0.5 CPU, 64 PIDs", free)
	}

	fallback := svc.EffectiveShellInfo(context.Background(), "err", "user:err", raw)
	if fallback["timeout"] != float64(90) || fallback["max_timeout"] != float64(600) {
		t.Fatalf("fallback timeouts = %+v; want 90, 600", fallback)
	}
	if svc.EffectiveShellInfo(context.Background(), "pro", "user:pro", nil) != nil {
		t.Fatal("expected nil for nil raw profile")
	}
}
