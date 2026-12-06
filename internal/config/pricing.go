package config

import (
	"math"
	"strings"
)

// ModelPricing configures USD rates per 1,000,000 tokens for one model.
type ModelPricing struct {
	InputUSD       float64 `yaml:"input_usd"`
	CachedInputUSD float64 `yaml:"cached_input_usd"`
	OutputUSD      float64 `yaml:"output_usd"`
}

// PricingConfig holds optional micro-USD unit rates for models and remote workers.
// All fields default to 0 (native-unit accounting without automatic USD conversion).
type PricingConfig struct {
	Models                map[string]ModelPricing `yaml:"models"`
	WorkerCPUSecUSD       float64                 `yaml:"worker_cpu_sec_usd"`
	WorkerMemoryMBMinUSD  float64                 `yaml:"worker_memory_mb_min_usd"`
	SandboxBandwidthGBUSD float64                 `yaml:"sandbox_bandwidth_gb_usd"`
}

// DefaultModelPricing provides optional reference USD / 1M-token rates for bundled models.
// Not applied automatically unless configured under pricing.models.
var DefaultModelPricing = map[string]ModelPricing{
	"deepseek-v4.1-flash": {InputUSD: 0.14, CachedInputUSD: 0.014, OutputUSD: 0.28},
	"glm-5.4":             {InputUSD: 0.50, CachedInputUSD: 0.05, OutputUSD: 1.50},
	"bge-m3":              {InputUSD: 0.02, CachedInputUSD: 0.002, OutputUSD: 0.0},
}

// Lookup returns the operator-configured pricing for model (0 / false when unconfigured).
func (p PricingConfig) Lookup(model string) (ModelPricing, bool) {
	if mp, ok := p.Models[model]; ok {
		return mp, true
	}
	low := strings.ToLower(strings.TrimSpace(model))
	for k, v := range p.Models {
		if strings.ToLower(strings.TrimSpace(k)) == low {
			return v, true
		}
	}
	return ModelPricing{}, false
}

// EstimateCostMicroUSD computes integer micro-USD (1 USD = 1,000,000 micro-USD)
// for a model invocation. input MUST be the provider total input tokens (which
// already includes cached tokens), so cached tokens are subtracted before
// multiplying by InputUSD to prevent double-billing.
func (p PricingConfig) EstimateCostMicroUSD(model string, input, cached, output int) int64 {
	mp, ok := p.Lookup(model)
	if !ok {
		return 0
	}
	if cached < 0 {
		cached = 0
	}
	nonCached := input - cached
	if nonCached < 0 {
		nonCached = 0
	}
	if output < 0 {
		output = 0
	}
	// Rate is USD per 1e6 tokens, and 1 USD = 1e6 micro-USD, so factors cancel:
	// micro-USD = tokens * USD_per_1M.
	micro := float64(nonCached)*mp.InputUSD +
		float64(cached)*mp.CachedInputUSD +
		float64(output)*mp.OutputUSD
	if micro <= 0 {
		return 0
	}
	return int64(math.Round(micro))
}

// EstimateWorkerCostMicroUSD converts remote worker CPU milliseconds to micro-USD.
func (p PricingConfig) EstimateWorkerCostMicroUSD(cpuMS int64) int64 {
	if cpuMS <= 0 || p.WorkerCPUSecUSD <= 0 {
		return 0
	}
	micro := (float64(cpuMS) / 1000.0) * p.WorkerCPUSecUSD * 1_000_000.0
	if micro <= 0 {
		return 0
	}
	return int64(math.Round(micro))
}
