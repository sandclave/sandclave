import { loops } from "sandclave:loops/v1";

const toolsForAssistant = tool.set([
  "preset.coding", "files.meta", "http.get", "memory.write",
  tool.builtin("memory.recall", { fixed: { store: "facts", k: 6 } }),
]);

function loop() {
  loops.onText(msg => {
    if (msg.text.trim() === "/help") return "I can remember preferences, edit files, run commands and fetch web pages.";
    if (!agent.info().model) return "Choose a chat model for this agent to get started. Send /help to see what I can do.";
    return loops.respond(msg, { history: 12, tools: toolsForAssistant, maxToolRounds: 6, maxToolCalls: 12 });
  });
}
