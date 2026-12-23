// af-prelude-version: 2
import { run, reviewer } from "sandclave:loops/v2";

function loop() {
  run(reviewer({ criteria: "Use fewer than six words.", iterations: 1 }));
}
