// af-prelude-version: 2
import { chat, isText } from "sandclave:loops/v2";

tool.use("files.read");

const read = chat({ tools: ["files_read"], maxToolRounds: 3 });

function loop(): void {
  while (true) {
    const msg = session.inbox();
    if (!isText(msg)) {
      session.skip("expected_user_text");
      continue;
    }
    if (msg.text === "/help") {
      session.send("Tell me which workspace and file to read.");
      continue;
    }
    const result = read(msg);
    session.send(result.ok ? result.text : "I couldn't complete that request.");
  }
}
