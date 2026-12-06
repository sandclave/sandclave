package replyrelay

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestReplyRelayPublishAndOrderedDelivery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "relay.db")
	rPub, err := Open(dbPath, "pod-b", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rPub.Close()

	rSub, err := Open(dbPath, "pod-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rSub.Close()
	rSub.SetPollInterval(15 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	got := make(chan Event, 8)
	go rSub.Start(ctx, func(ev Event) {
		got <- ev
	})

	// Event for another pod must NOT be consumed by pod-a.
	if err := rPub.Publish(ctx, "pod-c", "webhook", "wh-other", KindDeliver, `{"text":"ignore"}`); err != nil {
		t.Fatal(err)
	}
	if err := rPub.Publish(ctx, "pod-a", "webhook", "wh-1", KindDelta, `{"text":"hel"}`); err != nil {
		t.Fatal(err)
	}
	if err := rPub.Publish(ctx, "pod-a", "webhook", "wh-1", KindDelta, `{"text":"lo"}`); err != nil {
		t.Fatal(err)
	}
	if err := rPub.Publish(ctx, "pod-a", "webhook", "wh-1", KindEndTurn, `{}`); err != nil {
		t.Fatal(err)
	}

	var kinds, payloads []string
	deadline := time.After(3 * time.Second)
	for len(kinds) < 3 {
		select {
		case ev := <-got:
			if ev.TargetOwner != "pod-a" || ev.ReplyTo != "wh-1" {
				t.Fatalf("unexpected event delivered to pod-a: %+v", ev)
			}
			kinds = append(kinds, ev.Kind)
			payloads = append(payloads, ev.Payload)
		case <-deadline:
			t.Fatalf("timed out waiting for relay events; got %v", kinds)
		}
	}
	if kinds[0] != KindDelta || kinds[1] != KindDelta || kinds[2] != KindEndTurn {
		t.Fatalf("kinds = %v", kinds)
	}
	if payloads[0] != `{"text":"hel"}` || payloads[1] != `{"text":"lo"}` {
		t.Fatalf("payloads = %v", payloads)
	}
}
