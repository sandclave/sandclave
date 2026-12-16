# Sandclave External TypeScript Loop Starter

A strict, no-emit TypeScript starter project for checking Sandclave Prelude v2 loops locally against [`../../api/ts/af.d.ts`](../../api/ts/af.d.ts).

## Rules & Conventions

- Every script file must start with `// af-prelude-version: 2`.
- Loops run in QuickJS-NG with host operations — **no** Node.js (`fs`, `path`, `process`), DOM APIs, or `async`/`await`.
- For standalone single-file loops, prefer inference or `ReturnType<typeof session.inbox>` instead of importing types.
- In multi-file bundles, use `import type { ... }` for types and named relative imports (`import { fn } from "./helpers"`) for runtime values. Namespace imports (`import * as ns from "./x"`) are not supported for runtime bindings.
- Shared script packages (`import { ... } from "pkg"`) are resolved by Sandclave's bundler — not `node_modules` / npm.

## Commands

Typecheck with Studio's TypeScript or a local `tsc`:

```bash
tsc -p tsconfig.json
```

Run the two-turn scenario with `sandclave`:

```bash
sandclave loop test scenarios/echo.yaml
```

Try [project_guide.ts](src/project_guide.ts) to combine a local command, a custom tool and a built-in file reader. The scenario checks the command reply and a model turn with mocked tool results.

```bash
sandclave loop test scenarios/project_guide.yaml
```
