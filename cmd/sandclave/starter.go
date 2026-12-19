package main

import (
	"fmt"
	"strings"

	"github.com/sandclave/sandclave/api"
	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/studio"
)

// Both config layouts and the private desktop child use the same assistant.
func starterFiles(desktop, split bool) map[string]string {
	listen, profile := "127.0.0.1:8080", "local"
	if desktop {
		listen, profile = "127.0.0.1:0", "studio"
	}
	assistant := studio.PersonalAssistantTemplate()
	files := map[string]string{
		// Keep declarations outside any executable loop bundle.
		"types/sandclave/af.d.ts":             api.PreludeTypes,
		"types/sandclave/standard_loops.d.ts": api.LoopTypes,
		"types/sandclave/standard_tools.d.ts": api.ToolTypes,
		"tsconfig.json": `{
  "compilerOptions": {
    "target": "ES2020",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "lib": ["ES2020"],
    "types": [],
    "strict": true,
    "noEmit": true
  },
  "include": ["types/sandclave/*.d.ts", "loops/**/*.ts"]
}
`,
		"loops/assistant.ts":       assistant.Loop,
		"prompts/assistant.md":     assistant.Instructions,
		"scenarios/assistant.yaml": studio.ScenarioMarker + "agent: assistant\n" + assistant.Scenario,
	}
	system := `version: "1"

runtime:
  persistence: sqlite://./data/sandclave.db
`
	if !split {
		system += "  studio:\n    workspace: .\n"
	}
	system += fmt.Sprintf(`
environments:
  %[1]s:
    image: %[2]s

profiles:
  memory:
    default:
      stores:
        dialogue: {backend: main_db, table: dialogue, retention: 30d, window: 1000, requires: [kv]}
        facts: {backend: main_db, table: facts, retention: forever, requires: [kv, text_search]}
      write: [plugin:routing_table]
      recall: plugin:recency
  shell:
    %[1]s:
      environment: %[1]s
      project: workspace
      network: public

gateway:
  listen: "%[3]s"
`, profile, config.StudioAlpine, listen)
	agent := `loop: ./loops/assistant.ts
instructions: ./prompts/assistant.md
# Select a tool-capable chat model to enable live requests.
# model: default
memory: default
shell: ` + profile + `
capabilities: [` + strings.Join(assistant.Capabilities, ", ") + `]
`
	channels := `channels:
  - name: local
    type: webhook
    agent: assistant
    path: /webhook/local/
    token: "${WEBHOOK_TOKEN}"
  # LLM API. Uncomment, choose the client protocols and set the key.
  # - name: api
  #   type: chat
  #   protocols: [openai, anthropic]
  #   path: /v1/
  #   agents: [assistant]
  #   auth: key
  #   keys: ["${COMPAT_API_KEY}"]
`
	if !desktop {
		files[".env.example"] = `# Export a different random token for each service.
ADMIN_TOKEN=
WEBHOOK_TOKEN=
# Required only when runtime.credentials.enabled is true.
CREDENTIALS_MASTER_KEY=
`
	}
	if split {
		files["system.yaml"] = system
		files["channels.yaml"] = channels
		files["profiles/assistant.yaml"] = studio.ManagedMarker + "name: assistant\n" + agent
	} else {
		indent := func(text, prefix string) string {
			return prefix + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n"+prefix) + "\n"
		}
		if !desktop {
			system += indent(channels, "  ")
		}
		files["sandclave.yaml"] = system + "\nagents:\n  assistant:\n" + indent(agent, "    ")
	}
	return files
}
