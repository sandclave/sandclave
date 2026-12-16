// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";

tool.use("files.read");

function loop(): void {
  while (true) {
    const msg = session.inbox();
    if (msg.type !== "user" || typeof msg.text !== "string" || !msg.text.trim()) {
      session.skip("expected_user_text");
      continue;
    }
    if (msg.text === "/help") {
      session.send("Tell me which workspace and file to read.");
      continue;
    }
    const result = loops.turn(msg.text, { tools: ["files_read"], maxToolRounds: 3 });
    session.send(result.ok ? result.text : "I couldn't complete that request.");
  }
}
