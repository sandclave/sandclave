package looptest

import (
	"context"
	"testing"
)

func TestStandardBehaviorBoundaries(t *testing.T) {
	const address = "agent:writer"
	const url = "https://example.org/guide"
	search := map[string]string{"search.web": `{"ok":true,"results":[{"title":"Guide","url":"` + url + `","snippet":"Cited evidence."}]}`}
	text := []Input{{Text: "Write a guide."}}
	for _, tc := range []struct {
		name, call string
		scenario   Scenario
	}{
		{"research cites retrieved URLs", `run(researcher({count:1}))`, Scenario{
			Messages: text, Ops: search, LLM: []LLMReply{{Match: "Cited evidence.", Text: "Here it is."}},
			Expect: []string{"Here it is.\n\nSearch results:\n" + url}, ExpectOpsExact: []string{"search.web", "llm.chat"},
		}},
		{"research skips unsafe sources", `run(researcher())`, Scenario{
			Messages: text, Ops: map[string]string{"search.web": `{"ok":true,"results":[{"title":"Text","url":"javascript:test"}]}`},
			Expect: []string{"No sources found."}, ExpectOpsExact: []string{"search.web"},
		}},
		{"monitor pushes once for repeated results", `run({timer:schedule("watch",60,monitor({query:"Guide",channel:"test",replyTo:"inbox"}))})`, Scenario{
			Messages: []Input{{Type: "timer"}, {Type: "timer"}}, Ops: search, Expect: []string{"Guide\n" + url},
			ExpectOps: []string{"search.web", "session.state.set", "search.web", "session.state.get"},
		}},
		{"monitor ignores empty results", `run({timer:schedule("watch",60,monitor({query:"Guide"}))})`, Scenario{
			Messages: []Input{{Type: "timer"}}, Ops: map[string]string{"search.web": `{"ok":false}`},
			Expect: []string{}, ExpectOpsExact: []string{"session.state.get", "scheduler.every", "session.state.set", "search.web"},
		}},
		{"malformed worker reply stops delegation", `run(supervisor({workers:["` + address + `","agent:editor"]}))`, Scenario{
			Messages: text, Ops: map[string]string{"agent.request": `{"payload":{"foo":true}}`},
			Expect: []string{"A worker could not complete the request."}, ExpectOpsExact: []string{"agent.request"},
		}},
		{"worker replies are synthesized", `run(supervisor({workers:["` + address + `"]}))`, Scenario{
			Messages: text, Ops: map[string]string{"agent.request": `{"payload":{"text":"Ready"}}`}, LLM: []LLMReply{{Match: address, Text: "All ready."}},
			Expect: []string{"All ready."}, ExpectOpsExact: []string{"agent.request", "llm.chat"},
		}},
		{"review stops on failed draft", `run(reviewer({criteria:"Improve clarity.",iterations:3}))`, Scenario{
			Messages: text, LLM: []LLMReply{{Text: " "}}, Expect: []string{"I couldn't complete that request."}, ExpectOpsExact: []string{"llm.chat"},
		}},
		{"review passes use criteria", `run(reviewer({criteria:"Improve clarity.",iterations:2}))`, Scenario{
			Messages: text, LLM: []LLMReply{{Match: "Improve clarity.", Text: "Revised."}, {Text: "Draft."}},
			Expect: []string{"Revised."}, ExpectOpsExact: []string{"llm.chat", "llm.chat", "llm.chat"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.scenario.LoopSource = "// af-prelude-version: 2\nimport { run, researcher, supervisor, reviewer, schedule, monitor } from \"sandclave:loops/v2\";\nfunction loop(){ " + tc.call + "; }"
			result, err := RunWithResult(context.Background(), &tc.scenario)
			if err != nil {
				t.Fatal(err)
			}
			if !result.OK {
				t.Fatalf("%s sends=%q ops=%v checks=%v", result.Error, result.Sends, result.Ops, result.Assertions)
			}
		})
	}
}
