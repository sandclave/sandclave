package looptest

import (
	"context"
	"slices"
	"testing"
)

func TestToolSetScopedTurns(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		sc := &Scenario{
			Isolated: isolated,
			LoopSource: `// af-prelude-version: 2
import { loops as agentLoops } from "sandclave:loops/v1"
const read = tool.set([
  tool.builtin("files.read", {fixed: {workspace: "demo"}}),
  {name: "lookup", handler(args) { return {status: "LOOKUP_" + args.key}; }}
]);
const inventory = tool.set(["files.list"]);
function loop() {
  while (true) {
    const text = session.inbox().text;
    const result = agentLoops.turn(text, {tools: text === "inventory" ? inventory : read});
    session.send(result.ok ? result.text : result.reason);
  }
}`,
			Messages: []Input{{Text: "first"}, {Text: "inventory"}, {Text: "again"}},
			LLM: []LLMReply{
				{Match: "LOOKUP_42", Text: "found"},
				{ToolCalls: []map[string]any{
					{"id": "r", "name": "files_read", "args": map[string]any{"path": "README.md"}},
					{"id": "l", "name": "lookup", "args": map[string]any{"key": "42"}},
				}},
			},
			Ops:    map[string]string{"files.read": `{"ok":true,"content":"stub"}`},
			Expect: []string{"found", "invalid_call", "found"},
		}
		result, err := RunWithResult(context.Background(), sc)
		if err != nil || !result.OK {
			t.Fatalf("isolated=%v: %v, %+v", isolated, err, result)
		}
		want := []string{
			"tools.list", "llm.chat", "files.read", "llm.chat",
			"tools.list", "llm.chat",
			"tools.list", "llm.chat", "files.read", "llm.chat",
		}
		if !slices.Equal(result.Ops, want) {
			t.Fatalf("isolated=%v: got ops %v, want %v", isolated, result.Ops, want)
		}
	}
}
