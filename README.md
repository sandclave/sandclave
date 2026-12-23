<p align="center">
  <img src="assets/sandclave-banner.svg" alt="Sandclave" height="80">
</p>

# Sandclave

Sandclave is an open-source runtime for always-on TypeScript agents. You write the loop that decides when to reply, call a model, ask another agent or run a command. A single Go binary handles messages, state and tool permissions.

An agent can take a build request in Slack, run it in a Linux sandbox and answer questions about the result hours after the shell exits. Only the build needs a worker.

[Releases](https://github.com/sandclave/sandclave/releases) · [Examples](examples/ts-loop-starter/) · [TypeScript API](api/ts/) · [Studio](https://github.com/sandclave/studio) · [Sandclave Cloud](https://sandclave.com)

## Quick start

Build this checkout with Go 1.27.3+ using `make build`. The examples here require `sandclave:loops/v2`. If you use a [release binary](https://github.com/sandclave/sandclave/releases), follow the README for its tag.

Create a new project, test it offline and start the server. No model key or worker is required.

```sh
./sandclave init first-agent
./sandclave loop test first-agent/scenarios/assistant.yaml
./sandclave run -config first-agent
```

The test asks the assistant to read a mock README, then asks “What was the name again?” Look for **Juniper** in the last reply.

Connect [Studio](https://github.com/sandclave/studio#quick-start) to `http://127.0.0.1:8080` with the admin token printed at startup, or [enable the local webhook](https://github.com/sandclave/studio/blob/main/docs/getting-started.md#verify-the-install). Keep the starter on loopback. Send `/help` to try it, then [choose a tool-capable model](https://github.com/sandclave/studio/blob/main/docs/configuration.md#models--named-llm-providers) for live chat.

## Write a loop

Here’s a smaller version of the starter. It answers `/help` locally and gives the model one tool for everything else.

```ts
// af-prelude-version: 2
import { run, assistant } from "sandclave:loops/v2";

const answer = assistant({ history: 12, tools: tool.set(["files.read"]) });

function loop() {
  run(msg => {
    if (msg.text === "/help") return "Ask me about a project file.";
    return answer(msg);
  });
}
```

To try it, replace `first-agent/loops/assistant.ts` and update the first reply under `expect` in `first-agent/scenarios/assistant.yaml` to match. Rerun the offline test. The follow-up still works because `answer` includes recent conversation history.

## How it works

- **Conversations** run in isolated QuickJS-NG VMs without Node.js. Idle sessions can unload. Keep progress in `session.state` and longer-lived facts in [scoped memory](https://github.com/sandclave/studio/blob/main/docs/memory.md).
- **Channels** include Telegram, Discord, Slack, email and webhooks. Connect [OpenAI and Anthropic clients](https://github.com/sandclave/studio/blob/main/docs/openai-api.md) to an agent backed by your choice of hosted or local model.
- **Tools** run through the host. Grant access to MCP servers, HTTP, search or a browser per agent. [Schedule a monitor](examples/ts-loop-starter/src/monitor.ts) or [delegate to other agents](examples/ts-loop-starter/src/supervisor.ts).
- **Shell jobs** run on demand in a local sandbox or on [remote workers](https://github.com/sandclave/studio/blob/main/docs/architecture.md#remote-shell-workers). `shell.run` waits for a result. `shell.start` returns a job ID and the result arrives in the inbox. [Project files](https://github.com/sandclave/studio/blob/main/docs/shell-jobs.md) can carry changes between jobs.

## Moving from loops v1

This version replaces the `loops` object with named imports. Call `run(chat())` for a stateless bot or `run(assistant())` for dialogue history. Replace `loops.onText(fn)` and `loops.events(handlers)` with `run(fn)` and `run(handlers)`. Return `skip(reason)` to decline a reply.

Each behavior handles one message. Reuse `answer(msg)` inside a [manual inbox](examples/ts-loop-starter/src/file_reader_expanded.ts) and own delivery, or call `dispatch(msg, handlers)` to keep standard delivery. Use `turn(messages, options)` for custom model context. Alias the task factory as `agent as taskAgent` if you also need the host's `agent.info()`.

## Deployment

Start with SQLite or [run multiple instances](https://github.com/sandclave/studio/blob/main/docs/architecture.md) against shared PostgreSQL. Store files locally or on S3. Check your [configuration](sandclave.example.yaml) with `./sandclave doctor -config first-agent`.

Before upgrading, back up credentials and drain shell jobs. Upgrade the runtime and workers together.

## Development

Run `make fmt-check` and `make check`. For shared API changes, [test with Studio](https://github.com/sandclave/studio#test-with-a-runtime-checkout).

The runtime and self-hosted worker use [Apache-2.0](LICENSE). See [NOTICE](NOTICE). Contributors must agree to the [CLA](.github/CLA.md).
