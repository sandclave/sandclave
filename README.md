<div align="center">
  <img src="assets/sandclave-banner.svg" alt="Sandclave" height="96">
  <h1>Sandclave</h1>
  <p>Single-binary pure-Go runtime for programmable LLM agents.</p>
  <p>
    <img src="https://img.shields.io/github/v/release/sandclave/sandclave" alt="Release">
    <img src="https://img.shields.io/github/stars/sandclave/sandclave" alt="Stars">
    <img src="https://img.shields.io/github/forks/sandclave/sandclave" alt="Forks">
  </p>
</div>

Each conversation runs inside an isolated QuickJS-NG Wasm VM via `wazero` (`internal/script` strips TypeScript types in pure Go, no Node required). Your script controls the turn loop (`session.inbox()`, memory lookup, model calls, tools, `session.skip()`), while the Go engine enforces hard per-VM linear memory caps, keeps host-injected credentials outside the VM unless explicitly granted via `credentials:` / `credential.get()`, checks capabilities and quotas, runs safety filters, and executes sandboxed commands.

Sandclave is strictly headless and serves `/admin/api/` over HTTP for control, inspection, and live trace streaming. The desktop/web UI, full documentation, and runnable examples live in [Sandclave Studio](https://github.com/sandclave/studio).

## First test without credentials

```sh
sandclave init demo
cd demo
sandclave loop test scenarios/echo.yaml
sandclave config explain -agent echo
sandclave doctor
```

The generated `scenarios/echo.yaml` follows `agent: echo` in either config layout. Studio opens this same file. **Apply & save** writes the agent. **Save scenario** writes only its test. Review mock data before saving it to the project. To try a standalone YAML scenario against the configured agent, run `sandclave loop test -config . -agent echo path/to/test.yaml`. An explicit `-agent` overrides a filesystem `loop:` reference.

Edit `loops/echo.ts` and run the same scenario again. Change its expected reply to see a failure. Add `-json` before the scenario path for structured assertions and trace payloads. Review those payloads before sharing them.

Use `sandclave loop catalog` to see the method groups, bounds and unconditional grants. Start with `loops.chat()`, move to `loops.onText` for commands and use `loops.turn` inside your own inbox loop for custom delivery. Check direct standard loop calls with `sandclave loop check -config . -agent echo loops/echo.ts`. This static check recognizes imported aliases. Dynamic calls, handler code and tool permissions still need runtime checks.

## Example

`sandclave.yaml`:

```yaml
version: "1"

models:
  default:
    provider: openai
    model: gpt-4.1-mini
    api_key: ${OPENAI_API_KEY}

agents:
  helper:
    loop: ./loops/helper.ts
    model: default
    instructions: ./prompts/helper.md
    capabilities: [llm.chat]

gateway:
  listen: "127.0.0.1:8080"
  channels:
    - name: local
      type: webhook
      agent: helper
      path: /webhook/local/
```

Create `prompts/helper.md` with a short instruction such as “Answer in one sentence.” Save this [text assistant](examples/ts-loop-starter/src/chat.ts) as `loops/helper.ts`.

```ts
// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

function loop(): void {
  loops.chat();
}
```

Run it and send a message:

```bash
./sandclave run
curl -X POST localhost:8080/webhook/local/ \
  -H 'Content-Type: application/json' -d '{"from":"alice","text":"hello"}'
```

Editing `loops/helper.ts` while running reloads live sessions at their next park point. If a modified script fails to compile or declares the wrong prelude version, the reload is rejected and the previous version continues serving.

## Customize a chat one step at a time

The example above uses `loops.chat()` for stateless user-text chat. When one message needs special handling, keep the inbox and delivery behavior with `loops.onText`. Return a string for a local reply or a `loops.turn` result for a bounded model and tool exchange.

```ts
// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

const reader = tool.set(["files.list", "files.read"]);

function loop() {
  loops.onText(msg => {
    if (msg.text === "/help") return "Ask me about a workspace file.";
    return loops.turn(msg.text, { tools: reader, maxToolRounds: 2 });
  });
}
```

For this version, change the example agent's capabilities to `[llm.chat, tools, files]` and configure the workspace it should read. If you use an explicit `skills` list, include `files_list` and `files_read`. The `/help` reply runs locally. Other messages offer both tools to the model.

`tool.set` registers a batch once at the top level and returns its frozen list of model-facing names. Mix standard names, groups, presets, `tool.builtin(...)` and static definitions with handlers. Duplicate static names are rejected. Reuse the list in different calls, or omit `tools` on a turn that needs no tools. Registration leaves host access checks in place.

The wrapper skips events other than nonblank user text, uses a generic reply for failed turns, and attempts delivery once. Handler exceptions propagate. For custom delivery or other event types, call `loops.turn` inside your own `session.inbox()` loop. Text input uses the agent's effective instructions. A message array supplies the entire context, including any instructions, history and current user input. The turn itself never reads memory or sends a reply.

For history, start with `loops.assistant({ history: 20 })` and a dialogue store with the memory capability. To add your own commands, keep `loops.onText` and return `loops.respond(msg)` for ordinary messages. For goal-oriented tasks, `loops.agent()` plans first, then performs one bounded turn. Its single-goal equivalent is `loops.execute(msg.text)`. Tools are opt-in in each case.

Use `loops.events` to handle multiple event types in one inbox, `loops.router` for explicit routing, `loops.worker` for correlated requests, and `loops.schedule` for recurring session timers (requires the `scheduler` and `session.state` capabilities). Compose individual steps with `loops.workflow`. The Studio recipe picker includes runnable examples with mock scenarios.

See the [typed contract](api/ts/standard_loops.d.ts) and [project guide example](examples/ts-loop-starter/src/project_guide.ts) with a [mock scenario](examples/ts-loop-starter/scenarios/project_guide.yaml).

## Standard tools

A loop can register tools from the [embedded catalog](internal/standardtools/catalog.json) before its first turn. A file-only assistant can start with three read operations.

```ts
// af-prelude-version: 2
tool.use("files", { only: ["list", "read", "grep"] });
```

Use `tools.list()` when building the model request and `tools.run(name, args)` when the loop decides to execute a call. Names shown to models use underscores, for example `files_read`. The loop still controls dispatch, turn limits, retries, replies and errors. Registration grants no permissions. Include `tools` and the underlying capabilities such as `files` in the agent configuration. If you specify `skills`, include the model-facing names there.

For individual tools, use `defaults` for omitted values or `fixed` to remove a parameter from the schema and reject model attempts to supply it. A later static definition with the same name replaces the earlier one. Use `tool.builtin` to get a fresh definition for wrapping without registering it.

```ts
// af-prelude-version: 2
tool.use("files.read", { fixed: { workspace: "app" }, defaults: { limit: 100 } });
const patch = tool.builtin("files.patch", { fixed: { workspace: "app" }, requireRevision: true });
tool.def({
  ...patch,
  description: "Patch a file in app after reading its revision.",
  handler(args) {
    if (args.path === "generated.ts") throw new Error("Edit the generator instead");
    return patch.handler(args);
  },
});
```

For per-turn choices, return definitions from `tool.def(info => ...)`. Examples of group selection include `tool.use("files", { exclude: ["delete"] })`, `tool.use("shell", { timeout: 120 })` and `tool.use("preset.coding")`. The shell timeout is a default in seconds. Runtime limits still apply. Shell packages are an array of names and environment variables are a string map.

| Groups | Scope |
| --- | --- |
| `files`, `files.scratch` | Project working trees and snapshots, or session-local scratch files |
| `shell`, `search`, `browser` | One-shot jobs and packages, native web search and native browser page operations |
| `memory`, `agents`, `scheduler` | Scoped recall and facts, turn history, delegation and timers |
| `preset.readonly`, `preset.coding`, `preset.document_editor`, `preset.data_analysis`, `preset.research` | Curated selections. Review the included operations before enabling them. |

The standard `files_delete` handler requests host approval through the native tool guard. Other standard tools use the same host operations as handwritten scripts. An explicit policy requiring confirmation for another standard tool hides it until a guarded execution path is available. Fixed options constrain that handler only. For example, enabling shell access may allow writing files independently. Use host policy for security boundaries.

The library is an opt-in extension of Prelude v2. Direct references to `tool.use`, `tool.set` or `tool.builtin` load the library before namespace sealing. For a package-style API, add `// af-import: standard_tools` below the version directive, then use `standardTools.use("files.read")` or `tool.def(standardTools.files.read())`. Existing configured packages with that name take precedence. External TypeScript editors can include [the package declarations](api/ts/standard_tools.d.ts) alongside [af.d.ts](api/ts/af.d.ts) when using this import. Older v2 runtimes without these helpers need upgrading to run the corresponding examples.

After editing the catalog, run `go generate ./internal/standardtools` and synchronize Studio with `make docs-sync SANDCLAVE_DIR=../sandclave` from its root.

## Architecture

```
Channels (Telegram, QQ, OneBot v11/v12, Feishu, WeCom, Discord, Slack, Email, Webhook, GitHub, Bridge, OpenAI API)
        │
        ▼
  gateway + router        resolves tenant identity and routes message to session owner
        │
        ▼
  session (QuickJS Wasm)  one isolated TypeScript/JS loop per conversation: inbox -> ops -> send
        │
        ▼
  engine services         models, memory, tools, sandboxes, quotas, secrets
```

## Capabilities

| Area | Details |
|---|---|
| Scripting | Sandboxed per-conversation QuickJS-NG VM on `wazero` (Prelude v2) with hard linear-memory limits, CPU slice watchdogs, per-turn op caps, wall-clock timeouts, multi-file loop bundles & shared packages, script-defined tools (`tool.def`), native `search.*` & Playwright `browser.*` ops, built-in routing/memory/budget plugins, and `sandclave loop test`. |
| Models | OpenAI (Chat Completions and Responses), Anthropic (Messages), Gemini (Interactions), Sandclave Router, decision providers (`openai-decisions`, `gemini-decisions`, `systemone` for `llm.decide()`), `rerank`, and any OpenAI-compatible server (Ollama, vLLM, LiteLLM, OpenRouter) with streaming, tool calls, structured JSON output, `thinking` levels, `server_tools`, and prompt-cache accounting. |
| Channels | Telegram (polling, webhook, auto-setup, Managed Bot), QQ Bot (WebSocket and webhook), OneBot v11/v12 (`onebot11`, `onebot12`), Feishu/Lark, WeCom, Discord, Slack, Email (IMAP/SMTP), generic sync/async webhooks, GitHub webhooks (`github`), and an `openai`-compatible Chat Completions endpoint. |
| Memory & files | SQLite (with vector search), PostgreSQL (with or without `pgvector`), Qdrant, Redis, Redis vector search, and in-process memory; scoped per user, pool, or agent, plus media/file storage on local disk or S3 (`files.read`/`meta`/`grep`/`patch`, `files.max_total_bytes` / `max_tenant_bytes` ceilings, `scoped_s3`). |
| Sandboxed shell | Ephemeral command execution in gVisor (`runsc`), `microsandbox` (`msb`, with `--net-rule` on macOS/Windows), or remote `sandclave worker` nodes (multi-slot + RAM-budgeted queue, Linux `netns`+gVisor netstack, worker egress flags `-net-interface`/`-net-local-addr`/`-net-proxy`/`-net-proxy-dns`/`-net-bypass-hosts`/`-net-allow-opt-out`), declarative Nix packages (`shell.packages()`, native Windows `nova-nix` EROFS, per-package eval cache), plus SSH profiles and sandboxed stdio MCP servers. |
| Outbound network | Unified `netguard` ACLs (`net:` / `profiles.net` / `agents.*.net`) and `net.egress` (`interface`, `local_addr`, `proxy` for HTTP/HTTPS/SOCKS5, `proxy_dns`, `bypass_hosts`, `allow_opt_out`) across HTTP, browser, sandbox, SSH, search, and MCP HTTP; per-plan & per-cell `profiles.egress` (`runtime.cells.{default_egress_profile,plan_egress_profiles}` and host-admin `egress_profile`) for cell `http.request`, BYOK models, and managed Telegram while platform-shared models stay direct. |
| Tenancy & ops | Cross-channel user identity linking, Virtual Cells (`cells` with `LISTEN/NOTIFY` invalidation and `daily_tokens_cap`), sharded router (`gateway.router_workers`), cross-pod `replyrelay` / `chatreq`, DB config store (`runtime.config_store: database`), encrypted host-injected credentials, capability allow-lists, TypeScript/JS & classifier (`redirect:<model>`) safety filters, `hosted` mode lockdown, `/metrics`, `/healthz`/`/readyz`, OTLP HTTP/JSON, and Langfuse traces. |

## Deployment

| Tier | Shape | Backing stores |
|---|---|---|
| `single` | One process | SQLite or PostgreSQL (a second instance against the same store is refused). |
| `regional` | Multiple instances in one region | Shared PostgreSQL (`+pgvector`), optional Redis and S3. |
| `multi-region` | Independent regional deployments | Upstream router pins each tenant to a region. |

In `regional` mode, each conversation has a single instance lease. Messages arriving on peers go to `session_inbox` for the owner to drain, dead peers' sessions fail over on lease expiry, an instance losing DB connectivity fences its local actors before another node claims them, and graceful shutdown hands off in-flight work. Moving data across tiers uses built-in CLI commands:

```bash
sandclave migrate store -from sqlite://./data/sandclave.db -to postgres://...
sandclave migrate blobs ./data/media -kind media
sandclave user export u_abc -pubkey eu-move.pub -out u_abc.zip
```

### Worker and runtime upgrades

Drain running shell jobs before upgrading the runtime and workers together. A poll now returns a `lease_token` for each claim. Send it with the same bearer token and `worker_id` on every heartbeat and completion. Discard grants after a lease expires. Older workers cannot complete newly claimed jobs. Browser worker credentials expire after 24 hours and can be revoked sooner.

Cell and browser workers use the runtime upload endpoint. Other workers using direct S3 uploads must forward every signed header, including the upload metadata. The object store must retain this metadata and return it on HEAD. Package resolution requires the package list of a currently leased job.

In deployments that enforce capabilities, declare `scheduler` on agents that need timers. Configure an OIDC audience for provider login. Existing credentials can still be read, but older releases cannot read newly sealed credentials. Keep a compatible backup before upgrading.

## Build & Run

Requires **Go 1.27+** with `CGO_ENABLED=0` (Linux, macOS, or Windows; no C toolchain needed):

```bash
git clone https://github.com/sandclave/sandclave.git
cd sandclave
make            # or: CGO_ENABLED=0 go build -o sandclave ./cmd/sandclave
./sandclave run -config sandclave.example.yaml
```

Or build the container image with `docker build -t sandclave .`. To scaffold and verify a new deployment:

```bash
sandclave init mybot
sandclave doctor -config mybot
sandclave run -config mybot
```

## CLI Reference

| Command | Purpose |
|---|---|
| `sandclave run` | Start the runtime (default subcommand if omitted). |
| `sandclave init [DIR]` | Generate a starter config (`-layout dir` for split config files). |
| `sandclave validate` / `doctor` | Compile all scripts and validate config (`-online` probes live backends). |
| `sandclave config schema \| path \| show \| explain \| diff` | Inspect the schema, paths and settings. Compare resolved limits with `config diff -config ./demo -against ./other`. Add `-agent echo` for model, history, grants, shell and persistence. |
| `sandclave loop catalog \| check \| test` | Inspect the standard library, compile a loop script or run scripted turn assertions against it. |
| `sandclave tools import-openapi SPEC` | Generate YAML HTTP tool definitions from an OpenAPI specification. |
| `sandclave cred set \| get \| list \| delete` | Manage encrypted host credentials without passing secrets on `argv`. |
| `sandclave migrate store \| blobs` | Copy state or media blobs between SQLite/disk and PostgreSQL/S3. |
| `sandclave user keygen \| export \| import` | Export or import encrypted per-user bundles across cells. |
| `sandclave worker` | Start a remote sandbox worker daemon polling `/worker/api/v1/`. |
| `sandclave support-bundle` | Collect redacted configuration and diagnostic state. |
| `sandclave version` | Print binary, Prelude, and Go versions. |

Run `sandclave help <command>` for full flag documentation.

## Repository Layout

| Path | Contents |
|---|---|
| `cmd/sandclave` | CLI subcommands, worker entrypoint, and runtime wiring |
| `internal/vm` | QuickJS-NG + `wazero` loop VM host and Prelude v2 bridge |
| `internal/script` | Pure-Go TypeScript type stripper and AST/compile helpers |
| `internal/adminapi` | `/admin/api/*` HTTP/SSE control plane for Studio |
| `internal/core` | Session actors, supervisor, inbox/leases, sharded router, cells, configstore, replyrelay, chatreq, execguard, safety, quotas, shelljobs, telemetry |
| `internal/drivers` | Model providers, channel drivers, memory/blob backends, gVisor/microsandbox, `nixpkg` (`nix` + `nova-nix`), browser, chatapi, MCP, search |
| `internal/worker`, `internal/workerapi` | Disaggregated remote worker pool, `/worker/api/v1/*` API, Nix NAR/closure streaming, and isolated gVisor netstack |
| `internal/scriptpkg` | Script loader, multi-file loop bundles, relative / `// af-import:` resolver, and shared packages |
| `internal/builtins` | Embedded TypeScript defaults (`per_chat`, `routing_table`, `recency`, `semantic`, `token_budget`) |
| `api/` | Users OpenAPI schema and loop editor type definitions (`af.d.ts`) |

Run `make check` (`go vet ./...` and `go test ./...` with `CGO_ENABLED=0`) to run the test suite. Every loop and plugin declares `// af-prelude-version: 2`, and version mismatches are rejected at load.

## Contributors & License

<a href="https://github.com/sandclave/sandclave/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=sandclave/sandclave" />
</a>

Licensed under [Apache-2.0](LICENSE) (see [NOTICE](NOTICE)). Copyright Sandclave LLC.

Contributors must agree to the CLA in [`.github/CLA.md`](.github/CLA.md).
