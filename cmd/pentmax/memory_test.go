package main

import (
	"math"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/config"
)

func TestMemoryBudget(t *testing.T) {
	t.Parallel()
	cfg := config.Default()

	// The defaults fit the GOMEMLIMIT of deploy/compose.yaml (1024 MiB),
	// which sits below the container's 1152 MiB.
	if err := checkMemoryBudget(1024<<20, cfg); err != nil {
		t.Errorf("defaults under the compose limit: %v", err)
	}
	if got := memoryBudget(cfg); got > 1024<<20 {
		t.Errorf("budget %d MiB exceeds the compose limit", got>>20)
	}
	// The old 400 MiB limit could not hold a render.
	err := checkMemoryBudget(400<<20, cfg)
	if err == nil || !strings.Contains(err.Error(), "GOMEMLIMIT is 400 MiB") {
		t.Errorf("400 MiB: %v", err)
	}
	// Smaller renderer limits fit a smaller memory limit.
	cfg.Renderer.MaxBundleBytes, cfg.Renderer.MaxOutputBytes = 32<<20, 32<<20
	if err := checkMemoryBudget(512<<20, cfg); err != nil {
		t.Errorf("small renders: %v", err)
	}
	// Without GOMEMLIMIT nothing is checked.
	cfg.Renderer.MaxBundleBytes = 1 << 40
	if err := checkMemoryBudget(math.MaxInt64, cfg); err != nil {
		t.Errorf("no limit: %v", err)
	}
}
