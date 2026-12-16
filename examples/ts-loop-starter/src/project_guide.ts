// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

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
  loops.onText((msg) => {
    if (msg.text === "/help") return "Ask about the app project's documentation.";
    return loops.turn([
      { role: "system", content: agent.info().instructions },
      { role: "user", content: msg.text },
    ], { tools: guideTools });
  });
}
