// af-prelude-version: 2
import { run, chat } from "sandclave:loops/v2";

tool.use("files.read");

function loop(): void {
  run(chat({ tools: ["files_read"], maxToolRounds: 3 }));
}
