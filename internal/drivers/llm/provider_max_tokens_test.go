package llm

import (
	"testing"

	"github.com/sandclave/sandclave/internal/config"
)

func TestMaxTokensOfClampsCap(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Model
		opts Opts
		want int
	}{
		{
			name: "default when unset",
			cfg:  config.Model{},
			opts: Opts{},
			want: 4096,
		},
		{
			name: "opts overrides cfg when no cap",
			cfg:  config.Model{MaxTokens: 512},
			opts: Opts{MaxTokens: 2048},
			want: 2048,
		},
		{
			name: "cap clamps default 4096",
			cfg:  config.Model{MaxTokensCap: 256},
			opts: Opts{},
			want: 256,
		},
		{
			name: "cap clamps high per-call opts.MaxTokens",
			cfg:  config.Model{MaxTokens: 256, MaxTokensCap: 256},
			opts: Opts{MaxTokens: 8192},
			want: 256,
		},
		{
			name: "opts below cap preserved",
			cfg:  config.Model{MaxTokens: 256, MaxTokensCap: 256},
			opts: Opts{MaxTokens: 128},
			want: 128,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := maxTokensOf(tc.cfg, tc.opts); got != tc.want {
				t.Fatalf("maxTokensOf() = %d, want %d", got, tc.want)
			}
		})
	}
}
