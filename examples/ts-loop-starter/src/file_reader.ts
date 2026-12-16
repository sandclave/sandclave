// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

tool.use("files.read");

function loop(): void {
  loops.chat({ tools: ["files_read"], maxToolRounds: 3 });
}
