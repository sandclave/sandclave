// af-prelude-version: 2
import { run, turn } from "sandclave:loops/v2";

const guideTools = tool.set([
  tool.builtin("files.read", { fixed: { workspace: "app", max_bytes: 2048 } }),
  {
    name: "project_index",
    description: "Find the getting started guide for this project.",
    handler() {
      return { guide: "docs/getting-started.md" };
    },
  },
]);

function loop(): void {
  run((msg) => {
    if (msg.text === "/help") return "Ask about the app project's documentation.";
    return turn([
      { role: "system", content: agent.info().instructions },
      { role: "user", content: msg.text },
    ], { tools: guideTools });
  });
}
