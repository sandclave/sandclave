package main

import (
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/looptest"
)

func TestAssistantTools(t *testing.T) {
	// Match only information the model could have received from the tools.
	// A different sender must not retrieve the first sender's fact.
	sc, err := looptest.LoadFile("test.yaml", []byte(`
messages:
  - {from: alice, text: Save my preference}
  - {from: bob, text: Look up my preference}
  - {from: alice, text: Look up my preference}
  - {from: alice, text: Inspect a URL and run a job}
llm:
  - {match: PRIVATE_HEADER, text: leaked}
  - {match: ONLY_IN_SHELL, text: done}
  - {match: PRIVATE_TAIL, text: unbounded}
  - match: HTTP_BODY
    tool_calls:
      - {name: shell_exec, args: {command: "jq --version", packages: [jq]}}
  - match: Inspect a URL
    tool_calls:
      - {name: http_get, args: {url: "https://example.org"}}
  - {match: violet, text: found}
  - {match: "[]", text: absent}
  - match: Look up my preference
    tool_calls:
      - {name: memory_recall, args: {text: color}}
  - {match: "true", text: stored}
  - tool_calls:
      - {name: memory_write, args: {key: color, text: "Favorite color is violet"}}
ops:
  http.request: '{"status":200,"headers":{"Set-Cookie":"PRIVATE_HEADER"},"body":"HTTP_BODY`+strings.Repeat("x", 3000)+`PRIVATE_TAIL"}'
  shell.run: '{"ok":true,"stdout":"ONLY_IN_SHELL","exit_code":0}'
expect: [stored, absent, found, done]
expect_ops: [store.put, store.put, http.request, shell.run]
`))
	if err != nil {
		t.Fatal(err)
	}
	sc.LoopSource = starterFiles(true, false)["loops/assistant.ts"]
	sc.Isolated = true
	result, err := looptest.RunWithResult(t.Context(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK {
		t.Fatalf("sends=%q ops=%s assertions=%+v", result.Sends, strings.Join(result.Ops, ","), result.Assertions)
	}
}
