package looptest

import (
	"context"
	"strings"
	"testing"
)

func TestScenarioRoutesMultipleSchedules(t *testing.T) {
	const fixture = `loop_source: |
  // af-prelude-version: 2
  import { run, schedule } from "sandclave:loops/v2";
  function loop() {
    const a = schedule("a", 60, () => session.state.set("last", "A"));
    const b = schedule("b", "0 9 * * *", () => session.state.set("last", "B"));
    run({
      timer: [a, b],
      text: () => session.state.get("last") ?? "missing",
    });
  }
messages:
  - type: timer
    payload: { timer_id: scenario-timer-2 }
  - text: status
  - type: timer
  - text: status
  - type: timer
    payload: { timer_id: unrelated }
  - text: status
expect: [B, A, A]
expect_ops: [scheduler.every, scheduler.cron, session.skip]
`
	for range 2 {
		res := runInlineLoopTest(t, fixture)
		if !res.OK {
			t.Fatalf("multiple schedules: %s, ops=%v", res.Error, res.Ops)
		}
	}
}

func TestScenarioTimerInput(t *testing.T) {
	msg := buildSyntheticInputMessage(0, "test", Input{
		Type: "timer", From: "agent:other",
		Payload: map[string]any{"timer_id": "custom", "extra": "ignored"},
	})
	if msg.From != "system:scheduler" || msg.Provenance == nil || msg.Provenance.Kind != "timer" ||
		len(msg.Payload) != 1 || msg.Payload["timer_id"] != "custom" {
		t.Fatalf("unexpected timer: %+v", msg)
	}
	for _, bad := range []any{" ", nil, 1} {
		sc := &Scenario{
			LoopSource: "// af-prelude-version: 2\nfunction loop() { session.inbox(); }",
			Messages:   []Input{{Type: "timer", Payload: map[string]any{"timer_id": bad}}},
		}
		if _, err := RunWithResult(context.Background(), sc); err == nil || !strings.Contains(err.Error(), "payload.timer_id") {
			t.Errorf("timer id %v: got %v", bad, err)
		}
	}
}
