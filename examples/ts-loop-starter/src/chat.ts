// af-prelude-version: 2
import { run, chat } from "sandclave:loops/v2";

function loop(): void {
  run(chat());
}
