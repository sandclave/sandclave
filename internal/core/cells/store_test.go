package cells

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open("sqlite://" + filepath.Join(t.TempDir(), "cells.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestNamespaceAndEnvHelpers(t *testing.T) {
	if !ValidID("alice-cell_01") {
		t.Fatal("expected valid cell id")
	}
	for _, bad := range []string{"", "a", "bad/id", "bad:id", "bad|id", "../x", "UPPER"} {
		if ValidID(bad) {
			t.Fatalf("expected ValidID(%q) == false", bad)
		}
	}
	q := Qualify("cell-1", "helper")
	if q != "cell:cell-1/helper" {
		t.Fatalf("Qualify = %q", q)
	}
	cid, name, ok := ParseQualified(q)
	if !ok || cid != "cell-1" || name != "helper" {
		t.Fatalf("ParseQualified = (%q, %q, %v)", cid, name, ok)
	}
	if ch := ChannelName("cell-1", "ch_abc"); ch != "tgm:cell-1:ch_abc" {
		t.Fatalf("ChannelName = %q", ch)
	}
	if cid, bid, ok := ParseTelegramChannel("tgm:cell-1:ch_abc"); !ok || cid != "cell-1" || bid != "ch_abc" {
		t.Fatalf("ParseTelegramChannel = (%q, %q, %v)", cid, bid, ok)
	}
	if !HasEnvRef("Bearer ${OPENAI_API_KEY}") || HasEnvRef("sk-literal-123") {
		t.Fatal("HasEnvRef mismatch")
	}
}

func TestCellCRUDAndTokens(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	c, err := st.CreateCell(ctx, Cell{
		ID: "acme-1", OwnerUserID: "u1", Plan: "pro", MaxAgents: 5,
		InboxMaxDepth: 128, CellInboxMaxDepth: 512, MaxMessageBytes: 65536,
		MaxJobTimeoutS: 300, MaxBgJobTimeoutS: 900, SyncQueueWaitS: 60, BgQueueWaitS: 900,
		MaxConcurrentJobs: 2, MaxQueuedJobs: 8, MaxJobCPUs: 1.0, MaxJobPIDs: 256,
		MaxJobTmpBytes: 512 << 20, MaxJobOutputBytes: 256 << 10,
		MaxWriteBackFiles: 5000, MaxWriteBackBytes: 512 << 20,
		VMSliceTimeoutMS: 1000, VMMaxOpsPerTurn: 128, VMTurnTimeoutS: 300, VMMemoryBytes: 16 << 20,
	})
	if err != nil {
		t.Fatalf("CreateCell: %v", err)
	}
	if c.Status != StatusActive || c.MaxAgents != 5 || c.InboxMaxDepth != 128 || c.MaxJobCPUs != 1.0 || c.VMMaxOpsPerTurn != 128 {
		t.Fatalf("unexpected cell: %+v", c)
	}

	raw, meta, err := st.MintToken(ctx, "acme-1", "studio", time.Hour)
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}
	v, err := st.VerifyToken(ctx, raw)
	if err != nil || !v.Valid || v.CellID != "acme-1" || v.TokenID != meta.ID {
		t.Fatalf("VerifyToken = %+v, err=%v", v, err)
	}

	// Suspend blocks active tokens cleanly and preserves guardrail fields.
	upd, err := st.UpdateCell(ctx, Cell{ID: "acme-1", Status: StatusSuspended})
	if err != nil {
		t.Fatalf("UpdateCell suspend: %v", err)
	}
	if upd.InboxMaxDepth != 128 || upd.MaxConcurrentJobs != 2 || upd.VMTurnTimeoutS != 300 {
		t.Fatalf("partial UpdateCell clobbered guardrails: %+v", upd)
	}
	v, err = st.VerifyToken(ctx, raw)
	if err != nil || v.Valid || !v.Suspended {
		t.Fatalf("expected suspended verification, got %+v err=%v", v, err)
	}

	if _, err := st.UpdateCell(ctx, Cell{ID: "acme-1", Status: StatusActive}); err != nil {
		t.Fatalf("UpdateCell activate: %v", err)
	}
	if err := st.RevokeToken(ctx, "acme-1", meta.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	v, err = st.VerifyToken(ctx, raw)
	if err != nil || v.Valid || v.Suspended {
		t.Fatalf("expected invalid after revoke, got %+v err=%v", v, err)
	}
}

func TestCellResourcesAndWebhookLookup(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if _, err := st.CreateCell(ctx, Cell{ID: "cell-a"}); err != nil {
		t.Fatalf("CreateCell: %v", err)
	}
	if _, err := st.CreateCell(ctx, Cell{ID: "cell-b"}); err != nil {
		t.Fatalf("CreateCell B: %v", err)
	}

	if _, err := st.PutAgent(ctx, AgentRecord{CellID: "cell-a", Name: "bot", AgentYAML: "model: default\n", LoopSrc: "function loop() {}\n"}); err != nil {
		t.Fatalf("PutAgent: %v", err)
	}
	agentsB, err := st.ListAgents(ctx, "cell-b")
	if err != nil || len(agentsB) != 0 {
		t.Fatalf("expected cell-b to have no agents, got %+v err=%v", agentsB, err)
	}

	if _, err := st.PutModel(ctx, ModelRecord{CellID: "cell-a", Name: "m1", ConfigJSON: `{"provider":"openai"}`, SecretService: "model:m1"}); err != nil {
		t.Fatalf("PutModel: %v", err)
	}
	if _, err := st.PutChannel(ctx, ChannelRecord{
		CellID:               "cell-a",
		ID:                   "bot1",
		Name:                 "tg-main",
		Type:                 "telegram",
		Agent:                "bot",
		WebhookPathKey:       "wh_secret_path_a",
		SecretService:        "tg:bot1:token",
		WebhookSecretService: "tg:bot1:webhook",
	}); err != nil {
		t.Fatalf("PutChannel: %v", err)
	}
	ch, c, err := st.GetChannelByWebhookKey(ctx, "wh_secret_path_a")
	if err != nil || ch.CellID != "cell-a" || c.ID != "cell-a" {
		t.Fatalf("GetChannelByWebhookKey = (%+v, %+v, %v)", ch, c, err)
	}

	if _, err := st.PutSafety(ctx, SafetyRecord{CellID: "cell-a", Kind: "profile", Name: "strict", ConfigJSON: `[]`}); err != nil {
		t.Fatalf("PutSafety: %v", err)
	}
	if _, err := st.PutMemoryProfile(ctx, MemoryProfileRecord{CellID: "cell-a", Name: "mem1", ConfigJSON: `{}`}); err != nil {
		t.Fatalf("PutMemoryProfile: %v", err)
	}
	if _, err := st.PutPluginFile(ctx, PluginFileRecord{CellID: "cell-a", Pkg: "pkg1", FilePath: "index.ts", Content: "export {}"}); err != nil {
		t.Fatalf("PutPluginFile: %v", err)
	}
	if err := st.DeleteCell(ctx, "cell-a"); err != nil {
		t.Fatalf("DeleteCell: %v", err)
	}
	if _, _, err := st.GetChannelByWebhookKey(ctx, "wh_secret_path_a"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after DeleteCell, got %v", err)
	}
}

func TestCountAndExpiredCellsByPlan(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	now := int64(1700000000)
	st.now = func() time.Time { return time.Unix(now-7200, 0) }
	if _, err := st.CreateCell(ctx, Cell{ID: "demo-old", Plan: "demo"}); err != nil {
		t.Fatalf("CreateCell demo-old: %v", err)
	}
	st.now = func() time.Time { return time.Unix(now-60, 0) }
	if _, err := st.CreateCell(ctx, Cell{ID: "demo-new", Plan: "demo"}); err != nil {
		t.Fatalf("CreateCell demo-new: %v", err)
	}
	if _, err := st.CreateCell(ctx, Cell{ID: "paid-old", Plan: "starter"}); err != nil {
		t.Fatalf("CreateCell paid-old: %v", err)
	}

	cnt, err := st.CountCellsByPlan(ctx, "DEMO")
	if err != nil {
		t.Fatalf("CountCellsByPlan: %v", err)
	}
	if cnt != 2 {
		t.Fatalf("CountCellsByPlan(demo) = %d, want 2", cnt)
	}

	expired, err := st.ListExpiredCellsByPlan(ctx, "demo", now-3600)
	if err != nil {
		t.Fatalf("ListExpiredCellsByPlan: %v", err)
	}
	if len(expired) != 1 || expired[0].ID != "demo-old" {
		t.Fatalf("ListExpiredCellsByPlan() = %+v, want [demo-old]", expired)
	}
}

func TestManagedTelegramBotLookupAndClaims(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	now := time.Unix(1700000000, 0)
	st.now = func() time.Time { return now }

	if _, err := st.CreateCell(ctx, Cell{ID: "cell-a"}); err != nil {
		t.Fatalf("CreateCell A: %v", err)
	}
	if _, err := st.CreateCell(ctx, Cell{ID: "cell-b"}); err != nil {
		t.Fatalf("CreateCell B: %v", err)
	}

	// Multiple BYO channels with TelegramBotID=0 coexist cleanly (partial unique index).
	for _, cid := range []string{"cell-a", "cell-b"} {
		if _, err := st.PutChannel(ctx, ChannelRecord{
			CellID: cid, ID: "byo1", Name: "byo", Type: "telegram", Agent: "bot", Source: ChannelSourceBYO,
		}); err != nil {
			t.Fatalf("PutChannel BYO %s: %v", cid, err)
		}
	}

	// Managed bot ID is unique when non-zero, and coexists in cell-a with byo1.
	if _, err := st.PutChannel(ctx, ChannelRecord{
		CellID:        "cell-a",
		ID:            "mgr1",
		Name:          "managed-bot",
		Type:          "telegram",
		Agent:         "bot",
		Source:        ChannelSourceManaged,
		TelegramBotID: 99112233,
		OwnerTGUserID: 777001,
	}); err != nil {
		t.Fatalf("PutChannel Managed: %v", err)
	}
	if _, err := st.PutChannel(ctx, ChannelRecord{
		CellID:        "cell-b",
		ID:            "mgr_dup",
		Name:          "dup",
		Type:          "telegram",
		Agent:         "bot",
		Source:        ChannelSourceManaged,
		TelegramBotID: 99112233,
	}); err == nil {
		t.Fatal("expected duplicate telegram_bot_id conflict")
	}

	gotCh, gotCell, err := st.GetChannelByTelegramBotID(ctx, 99112233)
	if err != nil || gotCh.ID != "mgr1" || gotCh.Source != ChannelSourceManaged || gotCell.ID != "cell-a" {
		t.Fatalf("GetChannelByTelegramBotID = (%+v, %+v, %v)", gotCh, gotCell, err)
	}

	// Claim lifecycle: create -> bind user -> reject wrong user -> match by username -> complete.
	claim, err := st.CreateTelegramClaim(ctx, TelegramBotClaim{
		CellID:            "cell-a",
		ChannelName:       "support-bot",
		Agent:             "assistant",
		SuggestedUsername: "acme_support_bot",
		SuggestedName:     "Acme Support",
	})
	if err != nil {
		t.Fatalf("CreateTelegramClaim: %v", err)
	}
	if len("newbot_"+claim.ID) > 64 {
		t.Fatalf("deep link payload exceeds Telegram 64 char limit: %q", claim.ID)
	}
	if _, err := st.BindTelegramClaimUser(ctx, claim.ID, 555001, 42); err != nil {
		t.Fatalf("BindTelegramClaimUser: %v", err)
	}
	if _, err := st.BindTelegramClaimUser(ctx, claim.ID, 555002, 43); err == nil {
		t.Fatal("expected conflict binding second Telegram user to same claim")
	}
	matched, err := st.MatchPendingTelegramClaim(ctx, 555001, "Acme_Support_Bot")
	if err != nil || matched.ID != claim.ID {
		t.Fatalf("MatchPendingTelegramClaim = (%+v, %v)", matched, err)
	}
	if err := st.CompleteTelegramClaim(ctx, claim.ID, "mgr1", 99112233, "acme_support_bot"); err != nil {
		t.Fatalf("CompleteTelegramClaim: %v", err)
	}
	ready, err := st.GetTelegramClaim(ctx, claim.ID)
	if err != nil || ready.Status != ClaimStatusReady || ready.ResultChannelID != "mgr1" {
		t.Fatalf("GetTelegramClaim = (%+v, %v)", ready, err)
	}

	// Expiry check on pending claim.
	expClaim, err := st.CreateTelegramClaim(ctx, TelegramBotClaim{
		CellID: "cell-a", ChannelName: "late", Agent: "assistant", ExpiresAt: now.Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("CreateTelegramClaim expiring: %v", err)
	}
	now = now.Add(2 * time.Minute)
	gotExp, err := st.GetTelegramClaim(ctx, expClaim.ID)
	if err != nil || gotExp.Status != ClaimStatusExpired {
		t.Fatalf("expected expired status, got %+v err=%v", gotExp, err)
	}
}

func TestStoreWorkerLabelsRoundTripAndUpdate(t *testing.T) {
	ctx := context.Background()
	st, err := Open("sqlite://" + filepath.Join(t.TempDir(), "cells-labels.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if _, err := st.CreateCell(ctx, Cell{
		ID:           "cell-bad",
		WorkerLabels: []string{"bad,label"},
	}); err == nil {
		t.Fatal("expected error for invalid worker label")
	}

	created, err := st.CreateCell(ctx, Cell{
		ID:           "cell-lbl",
		Plan:         "pro",
		WorkerLabels: []string{" tier:high ", "tier:high", "kvm"},
	})
	if err != nil {
		t.Fatalf("CreateCell: %v", err)
	}
	if len(created.WorkerLabels) != 2 || created.WorkerLabels[0] != "tier:high" || created.WorkerLabels[1] != "kvm" {
		t.Fatalf("created.WorkerLabels = %v", created.WorkerLabels)
	}

	got, err := st.GetCell(ctx, "cell-lbl")
	if err != nil {
		t.Fatalf("GetCell: %v", err)
	}
	if len(got.WorkerLabels) != 2 || got.WorkerLabels[0] != "tier:high" || got.WorkerLabels[1] != "kvm" {
		t.Fatalf("got.WorkerLabels = %v", got.WorkerLabels)
	}

	// Nil WorkerLabels preserves existing labels.
	preserved, err := st.UpdateCell(ctx, Cell{ID: "cell-lbl", Plan: "ultra"})
	if err != nil {
		t.Fatalf("UpdateCell preserve: %v", err)
	}
	if len(preserved.WorkerLabels) != 2 || preserved.Plan != "ultra" {
		t.Fatalf("expected preserved labels and updated plan, got %+v", preserved)
	}

	// Empty non-nil slice clears labels.
	cleared, err := st.UpdateCell(ctx, Cell{ID: "cell-lbl", WorkerLabels: []string{}})
	if err != nil {
		t.Fatalf("UpdateCell clear: %v", err)
	}
	if len(cleared.WorkerLabels) != 0 {
		t.Fatalf("expected cleared labels, got %v", cleared.WorkerLabels)
	}
	gotCleared, err := st.GetCell(ctx, "cell-lbl")
	if err != nil {
		t.Fatalf("GetCell after clear: %v", err)
	}
	if len(gotCleared.WorkerLabels) != 0 {
		t.Fatalf("expected cleared labels persisted, got %v", gotCleared.WorkerLabels)
	}
}

func TestCellDailyTokensCapRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open("sqlite://" + filepath.Join(t.TempDir(), "cells-tokens.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	created, err := st.CreateCell(ctx, Cell{
		ID:             "cell-tok",
		Plan:           "demo",
		DailyTokensCap: 1_000_000,
	})
	if err != nil {
		t.Fatalf("CreateCell: %v", err)
	}
	if created.DailyTokensCap != 1_000_000 {
		t.Fatalf("created.DailyTokensCap = %d, want 1000000", created.DailyTokensCap)
	}

	got, err := st.GetCell(ctx, "cell-tok")
	if err != nil {
		t.Fatalf("GetCell: %v", err)
	}
	if got.DailyTokensCap != 1_000_000 {
		t.Fatalf("got.DailyTokensCap = %d, want 1000000", got.DailyTokensCap)
	}

	// Negative sentinel (-1) preserves existing cap.
	preserved, err := st.UpdateCell(ctx, Cell{ID: "cell-tok", DailyMicroUSDCap: -1, DailyTokensCap: -1, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1, Plan: "demo"})
	if err != nil {
		t.Fatalf("UpdateCell preserve: %v", err)
	}
	if preserved.DailyTokensCap != 1_000_000 {
		t.Fatalf("expected preserved DailyTokensCap 1000000, got %d", preserved.DailyTokensCap)
	}

	// Explicit 0 via PatchCell clears the token cap, while UpdateCell preserves caps.
	if _, err := st.UpdateCell(ctx, Cell{ID: "cell-tok", Status: StatusSuspended}); err != nil {
		t.Fatalf("UpdateCell status: %v", err)
	}
	afterStatus, err := st.GetCell(ctx, "cell-tok")
	if err != nil || afterStatus.DailyTokensCap != 1_000_000 {
		t.Fatalf("UpdateCell clobbered DailyTokensCap: got=%+v err=%v", afterStatus, err)
	}
	cleared, err := st.PatchCell(ctx, Cell{ID: "cell-tok", DailyMicroUSDCap: -1, DailyTokensCap: 0, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1})
	if err != nil {
		t.Fatalf("PatchCell clear: %v", err)
	}
	if cleared.DailyTokensCap != 0 {
		t.Fatalf("expected cleared DailyTokensCap 0, got %d", cleared.DailyTokensCap)
	}
}

func TestStoreEgressProfileRoundTripAndEvents(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "cells.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	var events []Event
	st.OnEvent(func(ev Event) { events = append(events, ev) })

	if _, err := st.CreateCell(ctx, Cell{ID: "bad-ep", EgressProfile: "bad/name"}); err == nil {
		t.Fatal("expected invalid egress_profile error")
	}

	created, err := st.CreateCell(ctx, Cell{
		ID:            "cell-ep",
		Plan:          "free",
		EgressProfile: " free_pool ",
	})
	if err != nil {
		t.Fatalf("CreateCell: %v", err)
	}
	if created.EgressProfile != "free_pool" {
		t.Fatalf("created.EgressProfile = %q, want free_pool", created.EgressProfile)
	}
	got, err := st.GetCell(ctx, "cell-ep")
	if err != nil || got.EgressProfile != "free_pool" {
		t.Fatalf("GetCell = %+v err=%v", got, err)
	}

	// PatchCell omitting EgressProfile preserves it.
	preserved, err := st.PatchCell(ctx, Cell{ID: "cell-ep", DailyMicroUSDCap: -1, DailyTokensCap: -1, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1, Status: StatusActive})
	if err != nil || preserved.EgressProfile != "free_pool" {
		t.Fatalf("expected preserved EgressProfile, got %+v err=%v", preserved, err)
	}

	// Update EgressProfile emits egress_changed.
	events = nil
	updated, err := st.PatchCell(ctx, Cell{ID: "cell-ep", DailyMicroUSDCap: -1, DailyTokensCap: -1, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1, EgressProfile: "pro_pool"})
	if err != nil || updated.EgressProfile != "pro_pool" {
		t.Fatalf("updated EgressProfile = %+v err=%v", updated, err)
	}
	foundChanged := false
	for _, ev := range events {
		if ev.Kind == "cell" && ev.CellID == "cell-ep" && ev.Name == "egress_changed" {
			foundChanged = true
		}
	}
	if !foundChanged {
		t.Fatalf("expected egress_changed event, got %+v", events)
	}

	// ClearEgressProfile resets it to "".
	cleared, err := st.PatchCell(ctx, Cell{ID: "cell-ep", DailyMicroUSDCap: -1, DailyTokensCap: -1, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1, ClearEgressProfile: true})
	if err != nil || cleared.EgressProfile != "" {
		t.Fatalf("expected cleared EgressProfile, got %+v err=%v", cleared, err)
	}
}

func TestConcurrentAgentImports(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t)
	for _, tc := range []struct {
		id, name string
		limit    int
		want     error
	}{
		{"same-name", "bot", 3, ErrConflict},
		{"one-slot", "another", 1, ErrQuota},
	} {
		if _, err := st.CreateCell(ctx, Cell{ID: tc.id, MaxAgents: tc.limit}); err != nil {
			t.Fatal(err)
		}
		results := make(chan error, 2)
		for _, name := range []string{"bot", tc.name} {
			go func() {
				_, err := st.CreateAgent(ctx, AgentRecord{CellID: tc.id, Name: name, LoopSrc: "function loop() {}"})
				results <- err
			}()
		}
		first, second := <-results, <-results
		if first == nil {
			first, second = second, first
		}
		if first != tc.want || second != nil {
			t.Fatalf("%s: %v, %v", tc.id, first, second)
		}
	}
}
