<p align="center">
  <img src="assets/sandclave-banner.svg" alt="Sandclave" height="80">
</p>

# Sandclave

**Always-on agents. On-demand compute.** Sandclave is an open-source runtime for self-hosting TypeScript agents. One headless Go binary routes messages, runs your conversation loops and manages state. Your loop decides when to reply locally, call a model or start a Linux job. When the job finishes, the shell exits and the conversation stays available.

[Quick start](#quick-start) · [Write a loop](#write-a-loop) · [Architecture](#architecture) · [Deployment](#deployment) · [Studio](https://github.com/sandclave/studio) · [Releases](https://github.com/sandclave/sandclave/releases)

## Quick start

**Desktop shortcut** · In a paired [Studio Desktop](https://github.com/sandclave/studio#quick-start) build, choose **Start locally**, then send `hello` to `echo` in Playground. Studio starts the included server on demand and handles admin authentication. The steps below run the same server independently with a local webhook.

For a local Linux shell in Studio, choose the `studio` shell profile and grant `shell.exec` to the agent. See [local workspace setup](https://github.com/sandclave/studio/blob/main/docs/getting-started.md#local-workspaces) for platform requirements. Studio and standalone servers enable shell packages at startup when they detect a working Nix or bundled Nova-Nix evaluator. Set `runtime.sandbox.nix.enabled: false` to disable package resolution.

You can run the starter without a model key, a worker or Node.js. With a matching [release binary](https://github.com/sandclave/sandclave/releases) in the current directory, skip the build. To build from source, use Go 1.27.3 or later and Make.

```sh
git clone https://github.com/sandclave/sandclave.git
cd sandclave
make build
```

Create a project and run its first test offline.

```sh
./sandclave init first-agent
./sandclave loop test first-agent/scenarios/echo.yaml
```

Look for **`echo: hello`**. The scenario sends `hello` to the agent named `echo` and checks the reply. Three files define that behavior.

| File under `first-agent/` | What to change |
| --- | --- |
| `sandclave.yaml` | Which loop the agent runs, which capabilities it has and where messages arrive |
| `loops/echo.ts` | How the agent handles a message |
| `scenarios/echo.yaml` | The input and expected reply, linked to the agent by name |

Start the server and leave it running. On subsequent starts, skip `init`.

```sh
./sandclave run -config first-agent
```

In a second terminal, send a real message to the local webhook. Keep the trailing slash.

```sh
curl http://127.0.0.1:8080/webhook/local/ \
  -H 'Content-Type: application/json' \
  -d '{"from":"alice","text":"hello"}'
```

The response should include `echo: hello`. In `first-agent/loops/echo.ts`, replace `"echo: "` with `"received: "` and send another message. Look for `received: hello`. Sandclave switches to a valid edit at the next safe pause in the loop. If compilation fails, the previous version continues serving.

Run the offline test again to see the old expectation fail. Restore the prefix before continuing.

**Prefer a visual editor?** Connect [Sandclave Studio](https://github.com/sandclave/studio#quick-start) to `http://127.0.0.1:8080`. The starter prints a temporary admin token at startup unless you configured credentials. Keep the token private and the starter on loopback. Studio opens the same loop and scenario through `/admin/api/`.

## Write a loop

Suppose a writing assistant should answer `/help` immediately and ask a model to handle everything else. Stop the server before changing the project configuration. Save this as `first-agent/loops/writer.ts`.

```ts
// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

function loop(): void {
  loops.onText(msg => {
    if (msg.text === "/help") return "Send a sentence to rewrite.";
    return loops.turn(msg.text);
  });
}
```

`loops.onText` waits for user text and sends the handler's return value. Calling `session.send` as well can produce a duplicate reply. `loops.turn` runs a bounded model and tool exchange. Passing a string includes the agent's instructions. Passing a message array gives you control over the entire context.

In `first-agent/sandclave.yaml`, replace the generated `agents` block with the following two sections. Keep `runtime` and `gateway` unchanged so the webhook still reaches `echo`.

```yaml
models:
  default:
    provider: openai
    base_url: http://127.0.0.1:11434/v1
    model: llama3.1

agents:
  echo:
    loop: ./loops/echo.ts
  writer:
    loop: ./loops/writer.ts
    model: default
    capabilities: [llm.chat]
```

### Test both branches offline

Save this as `first-agent/scenarios/writer.yaml`. The first line lets Studio manage the file. The `agent` field follows the configured source even if you later split the loop into multiple files.

```yaml
# sandclave studio scenario v1
agent: writer
messages:
  - text: /help
  - text: "Shorten this: The build has completed successfully."
llm:
  - text: The build passed.
expect:
  - Send a sentence to rewrite.
  - The build passed.
expect_ops_exact: [llm.chat]
```

```sh
./sandclave validate -config first-agent
./sandclave loop test first-agent/scenarios/writer.yaml
```

The test expects **two replies and exactly one model call**. The `llm` entry supplies the reply, so the local model server can stay offline.

For a live conversation, set `base_url` and `model` to match your server, restart Sandclave and select `writer` in Studio's **Playground**. For authenticated providers, reference an environment variable such as `api_key: ${OPENAI_API_KEY}` in the model configuration.

### Choose a loop

The writer above uses `onText` to receive messages and deliver replies. It returns a fixed answer for `/help` and calls `turn` for everything else. If every message follows the same rule, you can use a [standard loop](https://github.com/sandclave/studio/blob/main/docs/standard-loops.md) directly.

| What you want | For every message | Inside `loops.onText(msg => …)` |
| --- | --- | --- |
| Answer independently | `loops.chat()` | `loops.turn(msg.text)` |
| Include recent dialogue | `loops.assistant()` | `loops.respond(msg)` |
| Plan, then execute | `loops.agent()` | `loops.execute(msg.text)` |

All three pairs accept the same tool options. History also requires `memory` and a dialogue store. [Write a loop](https://github.com/sandclave/studio/blob/main/docs/loops.md) takes you from a chat reply to a file reader. [Composable helpers](https://github.com/sandclave/studio/blob/main/docs/composable-helpers.md) shows how to keep commands out of history and save only a revised answer.

| Other tasks | Entry point | Live setup |
| --- | --- | --- |
| Answer from search snippets with source links | [`researcher`](examples/ts-loop-starter/src/researcher.ts) | A model, `net.search` and a search provider |
| Draft and revise, or run a sequence of prompts | [`reviewer`](examples/ts-loop-starter/src/reviewer.ts) or `onText` with `workflow` | A model for each generation step |
| Route commands or combine worker replies | `router` or [`supervisor`](examples/ts-loop-starter/src/supervisor.ts) | Remote calls need `agent.request` and allowed contacts. Synthesis needs a model. |
| Answer an agent request | `worker` | A handler that returns a payload |
| Run a recurring task or track a search result | `schedule` or [`monitor`](examples/ts-loop-starter/src/monitor.ts) | `scheduler`, `session.state` and a running session. Monitoring also needs search. |
| Handle text commands or multiple event types | [`onText`](examples/ts-loop-starter/src/project_guide.ts) or `events` | Grant only the capabilities the handlers use. |

Run `./sandclave loop catalog` to inspect methods, behavior presets and required capabilities. Studio exposes the same presets under **Compose → Behavior**. A preset can combine several methods. For example, Workflow passes each message from `onText` to `workflow`.

Try a two-pass draft with a scripted model from the repository root.

```bash
./sandclave loop test examples/ts-loop-starter/scenarios/reviewer.yaml
```

Expect `Version two is here.` after two model calls. The [TypeScript starter](examples/ts-loop-starter/) includes more runnable scenarios. For manual control over event order and delivery, see the [explicit inbox loop](examples/ts-loop-starter/src/file_reader_expanded.ts) and [loop recipes](https://github.com/sandclave/studio/blob/main/docs/loop-recipes.md).

<details>
<summary>Tool registration, permissions and editor types</summary>

Register tools at the top level, then choose which ones a model can call. For a fixed selection, `const reader = tool.set(["files.read"])` registers the built-in reader and returns `["files_read"]`. Inside `loop()`, use `loops.chat({ tools: reader })`. Omit `tools` to skip tool discovery.

For a selection that depends on the message, pass filtered `ToolSpec` entries from `tools.list()` to `loops.turn`. You can mix specs and names. Each turn resolves the current visible definition by name. [Try the file reader example](examples/ts-loop-starter/src/tool_selection.ts) with `./sandclave loop test examples/ts-loop-starter/scenarios/tool_selection.yaml`.

- A file reader needs the `tools` and `files` capabilities, an accessible project and, for a model call, `llm.chat`. If you set a `skills` allowlist, include the model-facing names `files_list` and `files_read`.
- Use `tool.builtin` to wrap a built-in handler, `tool.def` for custom definitions, and `tools.list` and `tools.run` for manual dispatch. Review [preset contents](internal/standardtools/catalog.json) before enabling them.
- Registration grants no permissions. Fixed arguments constrain that handler only. Configure host policy, approvals, network access and resource limits for every permitted execution path.

Use the [Prelude declarations](api/ts/af.d.ts), [standard loops](api/ts/standard_loops.d.ts) and [standard tools](api/ts/standard_tools.d.ts) for editor support. The [tool guide](https://github.com/sandclave/studio/blob/main/docs/standard-tools.md) covers options, presets and custom handlers.

</details>

## Architecture

```mermaid
flowchart TD
    C[Channels and webhooks] --> R[Gateway and router]
    R --> S[Conversation inbox]
    S --> L[TypeScript loop]
    L -->|reply| C
    L -->|host operations| H[Go runtime]
    U[Studio] -.->|Admin API| H
    H --> M[Models and tools]
    H --> D[State, memory and files]
    H -->|shell job| W[Local sandbox or remote worker]
    W -->|result and file changes| H
```

**A conversation owns the loop.** Sandclave strips TypeScript types in Go and runs the script in an isolated QuickJS-NG VM inside wazero. Each script starts with `// af-prelude-version: 2`. Use the host operations provided by that version for I/O. Node.js modules, browser globals and arbitrary system access are unavailable inside the VM.

**An idle conversation can unload.** With persistent storage configured, keep progress in `session.state` so a fresh VM can pick it up. Globals and call stacks disappear on unload, restart or hot reload.

**Each shell runs one job.** `shell.run` waits for the result. `shell.start` returns a job ID and delivers a `shell.result` event later. Jobs can receive a project snapshot and return eligible changes to its working tree. Use `files.commit()` to create a versioned snapshot. [Shell jobs and files](https://github.com/sandclave/studio/blob/main/docs/shell-jobs.md) covers limits, packages and write-back.

## Configuration and diagnostics

Use `./sandclave init -layout dir other-project` for a split configuration with `system.yaml`, `channels.yaml` and `profiles/`. Both layouts accept `-config DIR`. Configuration paths resolve relative to the project. Standalone scenario paths such as `loop: ../src/chat.ts` resolve relative to the scenario file.

| Task | Command from the binary directory |
| --- | --- |
| Check local dependencies and configuration | `./sandclave doctor -config first-agent` |
| Inspect resolved limits and agent settings | `./sandclave config explain -config first-agent -agent echo` |
| Compare resolved settings | `./sandclave config diff -config first-agent -against other-project` |
| Check direct standard loop calls against grants | `./sandclave loop check -config first-agent -agent echo first-agent/loops/echo.ts` |
| Inspect loop helpers, limits and required capabilities | `./sandclave loop catalog` |
| Run a downloaded test against the saved agent | `./sandclave loop test -config first-agent -agent echo downloaded.yaml` |

An explicit `-agent` overrides a scenario's filesystem `loop` reference. Add `-json` before the scenario path for assertions and trace data. Review payloads before sharing them.

Use `./sandclave doctor -config first-agent -online` to probe configured backends. Verify permissions and sandbox availability with live operations. See the [annotated configuration](sandclave.example.yaml) and [configuration guide](https://github.com/sandclave/studio/blob/main/docs/configuration.md). Run `./sandclave help` for all commands, including credentials, OpenAPI tool imports, migrations and support bundles.

## Deployment

| Deployment | How it works |
| --- | --- |
| Single instance | Run one process with SQLite or PostgreSQL. The starter uses SQLite. |
| Regional | Run multiple instances against shared PostgreSQL. Inbox records, ownership leases and fencing coordinate session handoff. |
| Multiple regions | Route each tenant to its home region across independent deployments. See the [multi-region guide](https://github.com/sandclave/studio/blob/main/docs/multi-region.md). |

For a container build, run `docker build -t sandclave .` from the repository root. Use `/healthz`, `/readyz` and `/metrics` to monitor the server.

<details>
<summary>Channels, providers and storage</summary>

- **Inbound messages** can arrive through Telegram, Discord, Slack, QQ, OneBot, Feishu, WeCom, email, GitHub or generic webhooks. An [OpenAI-compatible channel](https://github.com/sandclave/studio/blob/main/docs/openai-api.md) lets Chat Completions clients talk to an agent.
- **Outbound model calls** use named providers such as OpenAI, Anthropic, Gemini or a compatible local server. Choose the provider independently of the channel. Check the provider's support for streaming, tools and structured output.
- **Memory and files** have separate backends. [Memory profiles](https://github.com/sandclave/studio/blob/main/docs/memory.md) select stores and recall behavior, with options including SQLite, PostgreSQL, Qdrant and Redis. Project and media blobs can live on disk or S3.

</details>

<details>
<summary>Execution backends, network policy and upgrades</summary>

- Run shell jobs locally with gVisor or microsandbox, or connect [remote workers](https://github.com/sandclave/studio/blob/main/docs/architecture.md#remote-shell-workers) using `./sandclave worker -server <gateway-url>` and `SANDCLAVE_WORKER_TOKEN`. Review the [worker flags](cmd/sandclave/worker.go) for limits, networking and Nix packages. SSH profiles are configured separately.
- Review `net`, `profiles.net` and agent policies for outbound access. Configure `net.egress` for interface, local address and proxy settings. Virtual cells can select named `profiles.egress` policies. Worker egress has its own flags.
- Drain jobs and upgrade the runtime and workers together. Each claim has a `lease_token`. Heartbeats and completions must use that lease, the same bearer token and the same worker ID. Discard expired grants. Browser worker tokens default to a 24-hour lifetime and can be revoked sooner.
- Cell and browser workers upload through the runtime. Direct S3 uploads must forward all signed headers and retain metadata for HEAD requests. Package resolution requires a currently leased job.
- Back up credentials before upgrading. Older versions cannot read newly sealed credentials. Configure an OIDC audience for provider login and grant `scheduler` and `session.state` to agents using `loops.schedule`.

</details>

## Development

The [CLI](cmd/sandclave/) wires the [VM](internal/vm/), [script loader](internal/scriptpkg/), [session engine](internal/core/), [drivers](internal/drivers/) and [admin API](internal/adminapi/). The [worker](internal/worker/) communicates through the [worker API](internal/workerapi/).

Run `make fmt-check` and `make check` for formatting, vet and tests. The Makefile sets `CGO_ENABLED=0`. After editing the standard tool catalog, run `go generate ./internal/standardtools`. For shared contract changes, [sync and test Studio](https://github.com/sandclave/studio#test-with-a-runtime-checkout).

### Rehearse a release

Run the [release workflow](.github/workflows/release.yml) manually with a version such as `v0.1.0-rc.1`. It runs CI and the [gVisor integration tests](.github/test-gvisor.sh), then builds and verifies five archives for Linux and Windows (AMD64 and ARM64) and macOS (Apple silicon). Download the archives and `SHA256SUMS.txt` from the workflow run. A manual run never publishes.

Only a pushed version tag publishes a GitHub release and container image. A tag like `v0.1.0-rc.1` produces a prerelease with a versioned image. A stable tag like `v0.1.0` also updates the minor and `latest` image tags.

## License and contributions

Sandclave Runtime and the self-hosted worker are licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE). Contributors must agree to the [CLA](.github/CLA.md). [Sandclave Studio](https://github.com/sandclave/studio) is a separate, source-available project.
