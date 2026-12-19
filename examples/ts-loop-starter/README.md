# Test a TypeScript loop

From this directory, run `sandclave loop test scenarios/chat.yaml` with a matching runtime on your path. Expect two replies and two model calls. The scenario supplies both answers, so you can try it without a provider key.

## Change one decision at a time

1. Start with [chat](src/chat.ts). `loops.chat()` answers each question independently.
2. Compare the [file reader](src/file_reader.ts). It gives the model the same tool on each question.
3. Open [tool selection](src/tool_selection.ts). `loops.onText` still waits and sends. Your code decides whether `loops.turn` can offer the reader for this question. Run `sandclave loop test scenarios/tool_selection.yaml` to check both branches.
4. Use the [manual inbox](src/file_reader_expanded.ts) when you need to control delivery too.

Run `tsc -p tsconfig.json` for strict checks against the [Prelude](../../api/ts/af.d.ts), [loop](../../api/ts/standard_loops.d.ts) and [tool](../../api/ts/standard_tools.d.ts) declarations. The compiler writes no output.

## How loops run

- Every script file must start with `// af-prelude-version: 2`.
- Loops run in QuickJS-NG with host operations — **no** Node.js (`fs`, `path`, `process`), DOM APIs, or `async`/`await`.
- For standalone single-file loops, prefer inference or `ReturnType<typeof session.inbox>` instead of importing types.
- In multi-file bundles, use `import type { ... }` for types and named relative imports (`import { fn } from "./helpers"`) for runtime values. Namespace imports (`import * as ns from "./x"`) are not supported for runtime bindings. Bundles share a scope. Give top-level declarations unique names even for private helpers, or nest them inside a function.
- Shared script packages (`import { ... } from "pkg"`) are resolved by Sandclave's bundler — not `node_modules` / npm.

## Choose a starting point

| What you want to customize | Example | Mock scenario |
| --- | --- | --- |
| Instructions only | [Built-in chat](src/chat.ts) | [chat.yaml](scenarios/chat.yaml) |
| Tools available to the model | [Chat with a file reader](src/file_reader.ts) | [file_reader.yaml](scenarios/file_reader.yaml) |
| Offer selected `ToolSpec` entries only for `/docs` | [Filter visible tools](src/tool_selection.ts) | [tool_selection.yaml](scenarios/tool_selection.yaml) |
| Commands, tools and model context | [Text handler with a project index](src/project_guide.ts) | [project_guide.yaml](scenarios/project_guide.yaml) |
| Which events to handle and how to reply | [Custom inbox with a standard turn](src/file_reader_expanded.ts) | [file_reader_expanded.yaml](scenarios/file_reader_expanded.yaml) |
| Search for evidence and cite the results | [Researcher](src/researcher.ts) | [researcher.yaml](scenarios/researcher.yaml) |
| Revise a draft against criteria | [Reviewer](src/reviewer.ts) | [reviewer.yaml](scenarios/reviewer.yaml) |
| Combine replies from two workers | [Supervisor](src/supervisor.ts) | [supervisor.yaml](scenarios/supervisor.yaml) |
| Check for changes every 15 minutes | [Monitor](src/monitor.ts) | [monitor.yaml](scenarios/monitor.yaml) |

## Run the examples

From this directory, use the TypeScript compiler and a matching Sandclave binary on your path.

```bash
tsc -p tsconfig.json
sandclave loop test scenarios/chat.yaml
sandclave loop test scenarios/researcher.yaml
sandclave loop test scenarios/reviewer.yaml
sandclave loop test scenarios/supervisor.yaml
sandclave loop test scenarios/monitor.yaml
sandclave loop test scenarios/file_reader.yaml
sandclave loop test scenarios/tool_selection.yaml
sandclave loop test scenarios/project_guide.yaml
sandclave loop test scenarios/file_reader_expanded.yaml
```

The scenarios run without provider keys. **Researcher** checks that a snippet reaches the model. Change only the mock search snippet. The second rule then returns `Missing guide snippet.` and the test fails. Omitting that fallback also fails the test on current versions when no rule matches. **Reviewer** checks a draft and one revision. **Supervisor** gets the same canned payload for two worker requests. **Monitor** receives two synthetic timer ticks immediately. Its second search returns the same result, so only the first tick writes a change.

For live use, configure a model for generation and a search provider for web queries. Supervisor needs workers named `writer` and `editor` that handle requests and return `{ text }`. Grant the caller `agent.request` and set `can_contact: [writer, editor]`. Monitor needs `scheduler`, `session.state` and `net.search`. It saves the latest result in session state. To send notifications, supply both a channel and recipient and grant `channel.push`. Use a persistent agent for unattended operation.

In `tool_selection.ts`, the first message calls only the model. The `/docs` handler selects `files_read` from `tools.list()`. The turn checks that selection against the current visible tools, so the trace shows two list operations. The model asks to read `README.md` and gets the mocked release name. The handler fixes the workspace to `app`. Live use needs `llm.chat`, `tools`, `files`, access to that workspace and permission to use `files_read`.

In `project_guide.ts`, `/help` returns a string immediately. The next message uses a scripted model, the custom `project_index` handler and a mocked `files.read` operation. Expect two replies and five recorded operations. The array passed to `loops.turn` includes the instructions explicitly. With a string, the helper adds them for you.

Compare `file_reader_expanded.ts` to see how to take over delivery. A `loops.onText` handler returns a reply. A custom inbox calls `session.send` itself. Combining both delivery paths can send two replies.
