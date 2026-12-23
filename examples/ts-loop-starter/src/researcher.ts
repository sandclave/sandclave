// af-prelude-version: 2
import { run, researcher } from "sandclave:loops/v2";

function loop() {
  run(researcher({ count: 3 }));
}
