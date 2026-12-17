// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

function loop() {
  loops.supervisor({ workers: ["agent:writer", "agent:editor"], timeoutSeconds: 10 });
}
