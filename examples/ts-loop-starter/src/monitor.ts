// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

function loop() {
  loops.monitor({ query: "Sandclave releases", every: "*/15 * * * *", channel: "", replyTo: "" });
}
