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
  listen: ":8080"
  channels:
    - name: local
      type: webhook
      agent: helper
      path: /webhook/local/
```

`loops/helper.ts`:

```ts
// af-prelude-version: 2
function loop() {
  while (true) {
    const msg = session.inbox();
    const reply = llm.chat([
      { role: "system", content: agent.info().instructions },
      { role: "user", content: msg.text || "" },
    ]);
    session.send(reply.text || "");
  }
}
```

Run it and send a message:

```bash
./sandclave run
curl -X POST localhost:8080/webhook/local/ \
  -H 'Content-Type: application/json' -d '{"from":"alice","text":"hello"}'
```

Editing `loops/helper.ts` while running reloads live sessions at their next park point. If a modified script fails to compile or declares the wrong prelude version, the reload is rejected and the previous version continues serving.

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
| Sandboxed shell | Ephemeral command execution in gVisor (`runsc`), `microsandbox` (`msb`, with `--net-rule` on macOS/Windows), or remote `sandclave worker` nodes (multi-slot + RAM-budgeted queue, Linux `netns`+gVisor netstack), declarative Nix packages (`shell.packages()`, native Windows `nova-nix` EROFS, per-package eval cache), plus SSH profiles and sandboxed stdio MCP servers. |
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
| `sandclave config schema \| path \| show` | Print JSON schema, resolved config path, or active configuration summary. |
| `sandclave loop check \| test` | Compile a loop script or run scripted turn assertions against it. |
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
