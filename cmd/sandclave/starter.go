package main

import (
	_ "embed"
	"fmt"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/vm"
)

//go:embed starter/assistant.ts
var starterLoop string

//go:embed starter/assistant.md
var starterInstructions string

//go:embed starter/assistant.yaml
var starterScenario string

// Both config layouts and the private desktop child use the same assistant.
func starterFiles(desktop, split bool) map[string]string {
	listen, profile := "127.0.0.1:8080", "local"
	if desktop {
		listen, profile = "127.0.0.1:0", "studio"
	}
	files := map[string]string{
		"loops/assistant.ts":       fmt.Sprintf("// af-prelude-version: %d\n", vm.PreludeVersion) + starterLoop,
		"prompts/assistant.md":     starterInstructions,
		"scenarios/assistant.yaml": studio.ScenarioMarker + starterScenario,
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
memory: conversational
shell: ` + profile + `
capabilities: [llm.chat, tools, memory, files, shell.exec, net.http]
`
	channels := `channels:
  - name: local
    type: webhook
    agent: assistant
    path: /webhook/local/
    token: "${WEBHOOK_TOKEN}"
  # OpenAI-compatible endpoint. Uncomment and set the key.
  # - name: api
  #   type: openai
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
