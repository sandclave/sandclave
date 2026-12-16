# Sandclave External TypeScript Loop Starter

A strict, no-emit TypeScript starter project for checking Sandclave Prelude v2 loops locally against [`../../api/ts/af.d.ts`](../../api/ts/af.d.ts).

## Rules & Conventions

- Every script file must start with `// af-prelude-version: 2`.
- Loops run in QuickJS-NG with host operations — **no** Node.js (`fs`, `path`, `process`), DOM APIs, or `async`/`await`.
- For standalone single-file loops, prefer inference or `ReturnType<typeof session.inbox>` instead of importing types.
- In multi-file bundles, use `import type { ... }` for types and named relative imports (`import { fn } from "./helpers"`) for runtime values. Namespace imports (`import * as ns from "./x"`) are not supported for runtime bindings.
- Shared script packages (`import { ... } from "pkg"`) are resolved by Sandclave's bundler — not `node_modules` / npm.

## Choose a starting point

| What you want to customize | Example | Mock scenario |
| --- | --- | --- |
| Instructions only | [Built-in chat](src/chat.ts) | [chat.yaml](scenarios/chat.yaml) |
| Tools available to the model | [Chat with a file reader](src/file_reader.ts) | [file_reader.yaml](scenarios/file_reader.yaml) |
| Commands, tools and model context | [Text handler with a project index](src/project_guide.ts) | [project_guide.yaml](scenarios/project_guide.yaml) |
| Which events to handle and how to reply | [Custom inbox with a standard turn](src/file_reader_expanded.ts) | [file_reader_expanded.yaml](scenarios/file_reader_expanded.yaml) |

## Run the examples

From this directory, use the TypeScript compiler and a matching Sandclave binary on your path.

```bash
tsc -p tsconfig.json
sandclave loop test scenarios/chat.yaml
sandclave loop test scenarios/file_reader.yaml
sandclave loop test scenarios/project_guide.yaml
sandclave loop test scenarios/file_reader_expanded.yaml
```

In `project_guide.ts`, `/help` returns a string immediately. The next message uses a scripted model, the custom `project_index` handler and a mocked `files.read` operation. Expect two replies and five recorded operations. The array passed to `loops.turn` includes the instructions explicitly. With a string, the helper adds them for you.

Compare `file_reader_expanded.ts` to see how to take over delivery. A `loops.onText` handler returns a reply. A custom inbox calls `session.send` itself. Combining both delivery paths can send two replies.
