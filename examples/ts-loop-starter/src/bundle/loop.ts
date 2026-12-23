// af-prelude-version: 2
import { chat, run } from "sandclave:loops/v2";
import type { ReplyFormat } from "./helpers";
import { formatReply } from "./helpers";

tool.def({
  name: "files_read",
  description: "Read a UTF-8 file from a workspace project.",
  params: {
    type: "object",
    properties: {
      workspace: { type: "string", description: "Workspace project name." },
      path: { type: "string", description: "File path inside the workspace." },
    },
    required: ["workspace", "path"],
  },
  handler(args) {
    return files.read(String(args.workspace || ""), String(args.path || ""));
  },
});

const answer = chat({ tools: ["files_read"] });

function loop(): void {
  const fmt: ReplyFormat = { prefix: "reply:" };
  run(msg => {
    const result = answer(msg);
    return result.ok ? formatReply(fmt, result.text) : result;
  });
}
