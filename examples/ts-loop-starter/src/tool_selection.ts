// af-prelude-version: 2
import { run, chat } from "sandclave:loops/v2";

tool.use("files", { only: ["list", "read"], fixed: { workspace: "app" } });

const answer = chat({
  tools: msg => msg.text.startsWith("/docs ") ? ["files_read"] : [],
  maxToolCalls: 1,
});

function loop() {
  run(answer);
}
