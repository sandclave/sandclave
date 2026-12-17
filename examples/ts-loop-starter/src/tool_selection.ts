// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

tool.use("files", { only: ["list", "read"], fixed: { workspace: "app" } });

function loop() {
  loops.onText(msg => {
    if (!msg.text.startsWith("/docs ")) return loops.turn(msg.text);

    const readers = tools.list().filter(spec => spec.function.name === "files_read");
    if (!readers.length) return "File reading is unavailable.";
    return loops.turn(msg.text, { tools: readers, maxToolCalls: 1 });
  });
}
