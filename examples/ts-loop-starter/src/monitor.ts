// af-prelude-version: 2
import { run, schedule, monitor } from "sandclave:loops/v2";

function loop() {
  run({ timer: schedule("releases", "*/15 * * * *", monitor({ query: "Sandclave releases" })) });
}
