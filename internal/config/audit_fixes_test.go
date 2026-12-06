package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditDuplicateDefaultWebhookRoutesAndTempURLOverlap(t *testing.T) {
	base := func() *Config {
		return &Config{
			Version: "1",
			Agents: map[string]Agent{
				"bot": {Loop: "plugin:per_chat"},
			},
		}
	}

	t.Run("duplicate default webhook path", func(t *testing.T) {
		c := base()
		c.Gateway.Channels = []Channel{
			{Name: "w1", Type: "webhook", Agent: "bot"},
			{Name: "w2", Type: "webhook", Agent: "bot"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "/webhook/") {
			t.Fatalf("expected duplicate /webhook/ error, got %v", err)
		}
	})

	t.Run("duplicate default ghhook path", func(t *testing.T) {
		c := base()
		c.Gateway.Channels = []Channel{
			{Name: "g1", Type: "ghhook", Agent: "bot", Secret: "s1"},
			{Name: "g2", Type: "ghhook", Agent: "bot", Secret: "s2"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "/hooks/github/") {
			t.Fatalf("expected duplicate /hooks/github/ error, got %v", err)
		}
	})

	t.Run("duplicate default telegram webhook path", func(t *testing.T) {
		c := base()
		c.Gateway.PublicURL = "https://edge.example.com"
		c.Gateway.Channels = []Channel{
			{Name: "t1", Type: "telegram", Mode: "webhook", Agent: "bot", Token: "tok1"},
			{Name: "t2", Type: "telegram", Mode: "webhook", Agent: "bot", Token: "tok2"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "/webhook/telegram/") {
			t.Fatalf("expected duplicate /webhook/telegram/ error, got %v", err)
		}
	})

	t.Run("temp_url overlaps channel route", func(t *testing.T) {
		c := base()
		c.Media.TempURL.Enabled = true
		c.Media.TempURL.Path = "/media/t/"
		c.Gateway.Channels = []Channel{
			{Name: "w1", Type: "webhook", Path: "/media/t/hook/", Agent: "bot"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "media.temp_url.path") {
			t.Fatalf("expected media.temp_url.path overlap error, got %v", err)
		}
	})
}

func TestAuditRegionalSigningKeyCellsPersistenceAndTriggers(t *testing.T) {
	regional := func() *Config {
		return &Config{
			Version: "1",
			Media: MediaConfig{
				Backend: "s3",
				S3:      MediaS3{Bucket: "media-bucket", Region: "auto"},
			},
			Runtime: Runtime{
				Cluster:     ClusterConfig{},
				Persistence: "postgres://u:p@db.internal:5432/af",
				Topology:    "regional",
				Admin:       AdminConfig{Operators: map[string]string{"ops": "${ADMIN_TOKEN}"}},
			},
			Agents: map[string]Agent{
				"bot": {Loop: "plugin:per_chat"},
			},
		}
	}

	t.Run("regional remote sandbox requires signing_key", func(t *testing.T) {
		c := regional()
		c.Runtime.Sandbox.Provider = "remote"
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "signing_key") {
			t.Fatalf("expected signing_key error, got %v", err)
		}
		c.Runtime.Sandbox.SigningKey = "${WORKER_SIGNING_KEY}"
		if err := validate("cfg.yaml", c); err != nil {
			t.Fatalf("unexpected error with signing_key: %v", err)
		}
	})

	t.Run("regional cells.persistence refuses sqlite and detects separate postgres server", func(t *testing.T) {
		c := regional()
		c.Runtime.Credentials.Enabled = true
		c.Runtime.Cells.Enabled = true
		c.Runtime.Cells.Persistence = "sqlite://./cells.db"
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "runtime.cells.persistence") {
			t.Fatalf("expected regional sqlite refusal, got %v", err)
		}
		c.Runtime.Cells.Persistence = "postgres://u:p@other-db:5432/af"
		if err := validate("cfg.yaml", c); err != nil {
			t.Fatalf("unexpected error for separate postgres cells.persistence: %v", err)
		}
		if SamePostgresServer(c.PersistencePath(), c.Runtime.Cells.Persistence) {
			t.Fatal("expected SamePostgresServer=false for other-db vs db.internal")
		}
	})

	t.Run("configdir refuses triggers inside system.yaml", func(t *testing.T) {
		dir := t.TempDir()
		sys := `version: "1"
triggers:
  - name: tick
    every: 5m
    target: { profile: bot }
`
		if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte(sys), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir, nil); err == nil || !strings.Contains(err.Error(), "triggers") {
			t.Fatalf("expected triggers refusal in system.yaml, got %v", err)
		}
	})
}

func TestAuditValidateModelOptions(t *testing.T) {
	f := false
	tr := true
	if err := ValidateModelOptions("a", Model{Provider: "anthropic", Model: "claude", Stream: &f}, "models"); err == nil {
		t.Fatal("expected anthropic stream=false rejection")
	}
	if err := ValidateModelOptions("g", Model{Provider: "gemini", Model: "gemini-2", Stream: &tr}, "models"); err == nil {
		t.Fatal("expected gemini stream=true rejection")
	}
	if err := ValidateModelOptions("a", Model{Provider: "anthropic", Model: "claude", ServerTools: []string{"web_search"}}, "models"); err == nil {
		t.Fatal("expected anthropic server_tools rejection")
	}
	if err := ValidateModelOptions("r", Model{Provider: "rerank", Model: "bge-reranker", Timeout: "-5s"}, "models"); err == nil {
		t.Fatal("expected negative timeout rejection")
	}
	if err := ValidateModelOptions("o", Model{Provider: "openai", Model: "gpt-4o", Timeout: "30s"}, "models"); err != nil {
		t.Fatalf("valid model rejected: %v", err)
	}
}
