// af-prelude-version: 2
import type { ReplyFormat } from "./helpers";
import { formatReply } from "./helpers";
import { isUserText } from "../guards";

tool.def((info) => {
  if (!info.shell) return null;
  const max = info.shell.max_timeout ?? 600;
  return {
    name: "shell_exec",
    description: `Run a shell command (default ${info.shell.timeout ?? 60}s, max ${max}s).`,
    params: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to execute." },
        timeout: {
          type: "number",
          minimum: 1,
          maximum: max,
          description: `Optional timeout in seconds (max ${max}s).`,
        },
      },
      required: ["command"],
    },
    handler(args) {
      return shell.run(String(args.command || ""), {
        timeout: typeof args.timeout === "number" ? args.timeout : undefined,
      });
    },
  };
});

function loop(): void {
  const fmt: ReplyFormat = { prefix: "reply:" };
  while (true) {
    const msg = session.inbox();
    if (!isUserText(msg)) {
      session.skip("expected_user_text");
      continue;
    }
    const res = llm.chat(
      [
        { role: "system", content: agent.info().instructions },
        { role: "user", content: msg.text },
      ],
      { tools: tools.list(), tool_choice: "auto" },
    );
    session.send(formatReply(fmt, res.text));
  }
}
