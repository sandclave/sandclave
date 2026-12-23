package scriptpkg

import (
	"strings"
	"testing"
)

func TestDirectLoopGrants(t *testing.T) {
	src, err := ResolveVirtualSource("main.ts", `// af-prelude-version: 2
import {assistant as answer, schedule as timer, chat, run} from "sandclave:loops/v2";
function loop(){
 // answer();
 const ignored = "chat()";
 const obj = { answer: () => {} };
 obj.answer();
 run({timer: timer("a", 60, () => {})});
}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(MissingLoopGrants(src, map[string]bool{"session.state": true}), ","); got != "schedule requires scheduler" {
		t.Fatal(got)
	}
}

func TestUsesChat(t *testing.T) {
	for call, want := range map[string]bool{
		"researcher()": true, `reviewer({criteria:"Short"})`: true,
		`supervisor({workers:["agent:a"]})`: true, `monitor({every:1,query:"A"})`: false,
		"run(assistant())": true, `schedule("a",60, () => {})`: false, "llm.chat([])": true,
		`const comment = "llm.chat()"`: false, "const ask = answer()": true,
	} {
		src, err := ResolveVirtualSource("main.ts", `// af-prelude-version: 2
import {run,assistant,assistant as answer,schedule,monitor,researcher,reviewer,supervisor} from "sandclave:loops/v2";
function loop(){`+call+`;}`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if UsesChat(src) != want {
			t.Errorf("UsesChat(%s) want %t", call, want)
		}
	}
}
