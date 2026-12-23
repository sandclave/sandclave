// af-prelude-version: 2
import { run, supervisor } from "sandclave:loops/v2";

function loop() {
  run(supervisor({ workers: ["agent:writer", "agent:editor"], timeoutSeconds: 10 }));
}
