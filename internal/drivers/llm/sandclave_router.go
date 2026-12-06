package llm

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
)

const (
	SandclaveDefaultBaseURL = "https://api.sandclave.cloud/v1"
	SandclaveAutoModel      = "sandclave/auto"
	SandclaveFastModel      = "deepseek-v4.1-flash"
	SandclaveSmartModel     = "glm-5.4"
	SandclaveEmbedModel     = "bge-m3"
)

func normalizeSandclaveConfig(cfg config.Model, msgs []Message, opts Opts) config.Model {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = SandclaveDefaultBaseURL
	}
	if cfg.APIKey == "" && !cfg.UserKeyed() {
		if envKey := os.Getenv("SANDCLAVE_CLOUD_KEY"); envKey != "" {
			cfg.APIKey = envKey
		}
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Model), SandclaveAutoModel) {
		cfg.Model = routeSandclaveModel(cfg, msgs, opts)
	}
	return cfg
}

func normalizeSandclaveEmbedConfig(cfg config.Model) config.Model {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = SandclaveDefaultBaseURL
	}
	if cfg.APIKey == "" && !cfg.UserKeyed() {
		if envKey := os.Getenv("SANDCLAVE_CLOUD_KEY"); envKey != "" {
			cfg.APIKey = envKey
		}
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = SandclaveEmbedModel
	}
	return cfg
}

// routeSandclaveModel inspects turn complexity (prompt size, tool schema count
// and size, multi-turn depth, and thinking preference) to pick between the fast
// model (deepseek-v4.1-flash) and the heavy reasoning/coding model (glm-5.4).
func routeSandclaveModel(cfg config.Model, msgs []Message, opts Opts) string {
	thinking := strings.ToLower(strings.TrimSpace(opts.Thinking))
	if thinking == "" {
		thinking = strings.ToLower(strings.TrimSpace(cfg.Thinking))
	}
	if thinking != "" && thinking != "off" {
		return SandclaveSmartModel
	}
	if len(opts.Tools) >= 4 {
		return SandclaveSmartModel
	}
	if len(opts.Tools) > 0 {
		if b, err := json.Marshal(opts.Tools); err == nil && len(b) > 2048 {
			return SandclaveSmartModel
		}
	}
	if len(msgs) >= 6 {
		return SandclaveSmartModel
	}
	chars := 0
	for _, m := range msgs {
		chars += len(m.Content)
		for _, p := range m.Parts {
			chars += len(p.Text)
		}
		if len(m.ToolCalls) >= 2 {
			return SandclaveSmartModel
		}
	}
	if chars > 6000 {
		return SandclaveSmartModel
	}
	return SandclaveFastModel
}
