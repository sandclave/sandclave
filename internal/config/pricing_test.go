package config

import "testing"

func TestPricingNoCachedDoubleBill(t *testing.T) {
	p := PricingConfig{
		Models: map[string]ModelPricing{
			"glm-5.4": {InputUSD: 1.00, CachedInputUSD: 0.10, OutputUSD: 2.00},
		},
		WorkerCPUSecUSD: 0.002,
	}
	// Provider reports total input = 1000 (which ALREADY includes 400 cached), output = 500.
	// Non-cached input = 600 * 1.00 = 600 micro-USD
	// Cached input     = 400 * 0.10 = 40 micro-USD
	// Output           = 500 * 2.00 = 1000 micro-USD
	// Total            = 1640 micro-USD (double-billing would yield 2040).
	got := p.EstimateCostMicroUSD("glm-5.4", 1000, 400, 500)
	if got != 1640 {
		t.Fatalf("EstimateCostMicroUSD = %d, want 1640", got)
	}
	// Cached > Input must clamp non-cached to 0.
	if gotClamp := p.EstimateCostMicroUSD("glm-5.4", 100, 300, 0); gotClamp != 30 {
		t.Fatalf("EstimateCostMicroUSD clamp = %d, want 30", gotClamp)
	}
	// Worker 1500ms at $0.002/sec = $0.003 = 3000 micro-USD.
	if w := p.EstimateWorkerCostMicroUSD(1500); w != 3000 {
		t.Fatalf("EstimateWorkerCostMicroUSD = %d, want 3000", w)
	}
}

func TestPricingDefaultsToNativeUnitsWhenUnconfigured(t *testing.T) {
	var p PricingConfig
	if mp, ok := p.Lookup("glm-5.4"); ok || mp != (ModelPricing{}) {
		t.Fatalf("expected unconfigured model lookup to return zero/false, got %+v ok=%v", mp, ok)
	}
	if cost := p.EstimateCostMicroUSD("glm-5.4", 1000, 200, 500); cost != 0 {
		t.Fatalf("EstimateCostMicroUSD unconfigured = %d, want 0", cost)
	}
	if w := p.EstimateWorkerCostMicroUSD(5000); w != 0 {
		t.Fatalf("EstimateWorkerCostMicroUSD unconfigured = %d, want 0", w)
	}
}
