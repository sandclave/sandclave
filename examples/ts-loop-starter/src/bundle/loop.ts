// af-prelude-version: 2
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

function loop(): void {
  const fmt: ReplyFormat = { prefix: "reply:" };
  while (true) {
    const msg = session.inbox();
    if (msg.type !== "user" || typeof msg.text !== "string" || !msg.text.trim()) {
      session.skip("expected_user_text");
      continue;
    }

    const messages: Parameters<typeof llm.chat>[0] = [];
    const instructions = agent.info().instructions;
    if (instructions && instructions.trim()) {
      messages.push({ role: "system", content: instructions });
    }
    messages.push({ role: "user", content: msg.text });

    const offered = tools.list();
    let finalText = "I couldn't complete that request.";

    for (let round = 0; round <= 3; round++) {
      const canUseTools = offered.length > 0 && round < 3;
      const res = canUseTools
        ? llm.chat(messages, { tools: offered, tool_choice: "auto" })
        : llm.chat(messages);
      const calls = res.tool_calls ?? [];
      if (calls.length === 0) {
        if (res.text && res.text.trim()) {
          finalText = res.text;
        }
        break;
      }
      if (!canUseTools) {
        break;
      }
      const normalizedCalls = calls.map((tc, idx) => ({
        id: tc.id || `call_${round}_${idx}`,
        name: tc.name,
        args: tc.args ?? (typeof tc.arguments === "string" ? (json.decode(tc.arguments) as Record<string, unknown>) : {}),
      }));
      messages.push({
        role: "assistant",
        content: res.text || "",
        tool_calls: normalizedCalls,
        thinking_blocks: res.thinking_blocks ?? undefined,
      });
      for (const tc of normalizedCalls) {
        let out: unknown;
        try {
          out = tools.run(tc.name, tc.args);
        } catch (err) {
          out = { ok: false, error: err instanceof Error ? err.message : String(err) };
        }
        messages.push({
          role: "tool",
          tool_call_id: tc.id,
          content: json.encode(out),
        });
      }
    }

    session.send(formatReply(fmt, finalText));
  }
}
