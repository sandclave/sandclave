package scriptpkg

import (
	"strings"
	"testing"
)

func TestDirectLoopGrants(t *testing.T) {
	src, err := ResolveVirtualSource("main.ts", `// af-prelude-version: 2
import {loops as L} from "sandclave:loops/v1";
function loop(){
 // L.assistant();
 const ignored = "L.chat()";
 L.schedule(60, () => {});
}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(MissingLoopGrants(src, map[string]bool{"session.state": true}), ","); got != "loops.schedule requires scheduler" {
		t.Fatal(got)
	}
}

func TestUsesChat(t *testing.T) {
	for call, want := range map[string]bool{
		"L.researcher()": true, `L.reviewer({criteria:"Short"})`: true,
		`L.supervisor({workers:["agent:a"]})`: true, `L.monitor({every:1,query:"A"})`: false,
		"L.assistant()": true, "L.schedule(60, () => {})": false, "llm.chat([])": true,
		`const comment = "llm.chat()"`: false,
	} {
		src, err := ResolveVirtualSource("main.ts", `// af-prelude-version: 2
import {loops as L} from "sandclave:loops/v1";
function loop(){`+call+`;}`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if UsesChat(src) != want {
			t.Errorf("UsesChat(%s) want %t", call, want)
		}
	}
}
