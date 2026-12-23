import { run, assistant } from "sandclave:loops/v2";

const toolsForAssistant = tool.set([
  "preset.coding", "files.meta", "http.get", "memory.write",
  tool.builtin("memory.recall", { fixed: { store: "facts", k: 6 } }),
]);

const answer = assistant({ history: 12, tools: toolsForAssistant, maxToolRounds: 6, maxToolCalls: 12 });

function loop() {
  run(msg => {
    if (msg.text.trim() === "/help") return "I can remember preferences, edit files, run commands and fetch web pages.";
    if (!agent.info().model) return "Choose a chat model for this agent to get started. Send /help to see what I can do.";
    return answer(msg);
  });
}
