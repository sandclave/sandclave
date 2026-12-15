package memory_test

import (
	"context"
	"sort"
	"testing"

	"github.com/sandclave/sandclave/internal/core/memory"
	"github.com/sandclave/sandclave/internal/drivers/volatile"
)

// openOne backs a test with ONE volatile store; tests wrap it locally as
// many sessions of however many users — every wrapper in a test shares the
// same physical store.
func openOne(t *testing.T) memory.BackendHandle {
	t.Helper()
	reg := memory.NewRegistry()
	reg.RegisterProvider(volatile.Provider{})
	reg.AddBackend("v", "volatile", nil)
	if err := reg.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	h, ok := reg.Handle("v")
	if !ok {
		t.Fatal("no handle")
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func wrap(h memory.BackendHandle, scoping string, mode memory.ScopeMode, user string) memory.BackendHandle {
	return memory.WrapScoped(h, scoping, mode, memory.Caller{ScopeUUID: user, PersonalUUID: user}, memory.PoolScope{})
}

func mustPut(t *testing.T, h memory.BackendHandle, key string, val string) {
	t.Helper()
	if err := h.Put("t", key, val, memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}
}

func mustGet(t *testing.T, h memory.BackendHandle, key string) (string, bool) {
	t.Helper()
	v, ok, err := h.Get("t", key)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := v.(string)
	return s, ok
}

func queryKeys(t *testing.T, h memory.BackendHandle, q memory.Query) []string {
	t.Helper()
	it, err := h.Query("t", q)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for it.Next() {
		out = append(out, it.Record().Key)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestInteractiveIsolation: the property oscar prioritized — one user's
// session can never read another user's rows, even with the same key.
func TestInteractiveIsolation(t *testing.T) {
	raw := openOne(t)
	a := wrap(raw, "user", memory.ModeInteractive, "u1")
	b := wrap(raw, "user", memory.ModeInteractive, "u2")

	mustPut(t, a, "turn:1", "A-secret")
	mustPut(t, b, "turn:1", "B-secret") // same key, no collision

	if v, ok := mustGet(t, a, "turn:1"); !ok || v != "A-secret" {
		t.Fatalf("A must read own row, got %q ok=%v", v, ok)
	}
	// Same key from B returns B's own row, never A's.
	if v, ok := mustGet(t, b, "turn:1"); !ok || v != "B-secret" {
		t.Fatalf("B must read its own row, not A's: got %q ok=%v", v, ok)
	}
	for _, k := range queryKeys(t, b, memory.Query{Kind: "prefix", Prefix: "turn:"}) {
		if k != "turn:1" {
			t.Fatalf("B's prefix query leaked A's key %q", k)
		}
	}
	// The raw handle shows both prefixed rows (storage shape proof).
	if keys := queryKeys(t, raw, memory.Query{Kind: "all"}); len(keys) != 2 {
		t.Fatalf("raw store holds %v, want 2 rows", keys)
	}
}

// TestServiceStratum: interactive sessions read service rows but never write
// them; service contexts write the service stratum, not a user stratum.
func TestServiceStratum(t *testing.T) {
	raw := openOne(t)
	user := wrap(raw, "user", memory.ModeInteractive, "u1")
	svc := wrap(raw, "user", memory.ModeService, "")

	mustPut(t, svc, "kb:faq", "fleet-wide")
	if v, ok := mustGet(t, user, "kb:faq"); !ok || v != "fleet-wide" {
		t.Fatalf("interactive must read service rows, got %q ok=%v", v, ok)
	}
	mustPut(t, user, "note", "mine")
	if _, ok := mustGet(t, svc, "note"); ok {
		t.Fatal("service context must not read user rows")
	}
	if _, ok := mustGet(t, raw, "service|note"); ok {
		t.Fatal("interactive write must not land in the service stratum")
	}
	if _, ok := mustGet(t, raw, "user:u1|note"); !ok {
		t.Fatal("interactive write must land in the user scope")
	}
}

// TestLegacyStratum: pre-upgrade rows (unprefixed) stay readable by everyone
// and queries return them with stripped keys; new writes never use legacy.
func TestLegacyStratum(t *testing.T) {
	raw := openOne(t)
	user := wrap(raw, "user", memory.ModeInteractive, "u1")

	mustPut(t, raw, "old:turn", "pre-upgrade") // direct raw write = legacy row
	if v, ok := mustGet(t, user, "old:turn"); !ok || v != "pre-upgrade" {
		t.Fatalf("legacy row must stay readable, got %q ok=%v", v, ok)
	}
	keys := queryKeys(t, user, memory.Query{Kind: "prefix", Prefix: "old:"})
	if len(keys) != 1 || keys[0] != "old:turn" {
		t.Fatalf("legacy key must appear stripped in queries: %v", keys)
	}
}

// TestMaintenanceMode: engine-fired contexts (the nightly distiller) read
// every scope with raw scope-visible keys, enumerate user scopes, and write
// scope-explicitly.
func TestMaintenanceMode(t *testing.T) {
	raw := openOne(t)
	a := wrap(raw, "user", memory.ModeInteractive, "u1")
	b := wrap(raw, "user", memory.ModeInteractive, "u2")
	maint := wrap(raw, "user", memory.ModeMaintenance, "")

	mustPut(t, a, "turn:1", "A")
	mustPut(t, b, "turn:2", "B")
	if err := maint.Put("t", "user:u1|deep", "distilled", memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}

	got := queryKeys(t, maint, memory.Query{Kind: "all"})
	want := map[string]bool{"user:u1|turn:1": true, "user:u2|turn:2": true, "user:u1|deep": true}
	if len(got) != len(want) {
		t.Fatalf("maintenance read-all %v, want %v", got, want)
	}
	for _, k := range got {
		if !want[k] {
			t.Fatalf("maintenance saw unexpected key %q", k)
		}
	}
	// The distilled row is in u1's stratum: u1 reads it through the
	// interactive boundary, u2 does not.
	if v, ok := mustGet(t, a, "deep"); !ok || v != "distilled" {
		t.Fatalf("u1 must read its distilled row, got %q ok=%v", v, ok)
	}
	if _, ok := mustGet(t, b, "deep"); ok {
		t.Fatal("u2 must not read u1's distilled row")
	}
	sc, ok := maint.(memory.ScopeEnumerator)
	if !ok {
		t.Fatal("maintenance handle must implement ScopeEnumerator")
	}
	scopes, err := sc.Scopes("t")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 || scopes[0] != "user:u1" || scopes[1] != "user:u2" {
		t.Fatalf("Scopes() = %v, want [user:u1 user:u2]", scopes)
	}
}

// TestAgentScoping: scope: agent keeps one pool for the whole agent (the
// pre-isolation opt-out), shared by every user session.
func TestAgentScoping(t *testing.T) {
	raw := openOne(t)
	a := wrap(raw, "agent", memory.ModeInteractive, "u1")
	b := wrap(raw, "agent", memory.ModeInteractive, "u2")

	mustPut(t, a, "pool", "shared-by-design")
	if v, ok := mustGet(t, b, "pool"); !ok || v != "shared-by-design" {
		t.Fatalf("agent scope must share one pool, got %q ok=%v", v, ok)
	}
}

// TestSharedUnwrapped: shared bindings are never wrapped — kb writes are raw
// and visible to service contexts, exactly as before isolation.
func TestSharedUnwrapped(t *testing.T) {
	raw := openOne(t)
	svc := wrap(raw, "user", memory.ModeService, "")
	shared := memory.WrapScoped(raw, "", memory.ModeInteractive, memory.Caller{ScopeUUID: "u1", PersonalUUID: "u1"}, memory.PoolScope{})
	mustPut(t, shared, "kb:x", "v")
	if _, ok := mustGet(t, svc, "kb:x"); !ok {
		t.Fatal("shared store writes must be raw (visible to service contexts)")
	}
}

// TestModeOf: provenance kinds map to the maintenance/service/interactive
// classes; the provenance stamp is what unforgeably admits maintenance reads.
func TestModeOf(t *testing.T) {
	cases := []struct {
		kind, user string
		want       memory.ScopeMode
	}{
		{"system", "", memory.ModeMaintenance},
		{"scheduler", "", memory.ModeMaintenance},
		{"system", "u1", memory.ModeMaintenance}, // engine-fired stays maintenance
		{"", "u1", memory.ModeInteractive},
		{"agent", "u1", memory.ModeInteractive},
		{"agent", "", memory.ModeService},
		{"", "", memory.ModeService},
	}
	for _, c := range cases {
		if got := memory.ModeOf(c.kind, c.user); got != c.want {
			t.Errorf("ModeOf(%q, %q) = %v, want %v", c.kind, c.user, got, c.want)
		}
	}
}

// TestDeleteAcrossStrata: forget removes the key wherever it lives.
func TestDeleteAcrossStrata(t *testing.T) {
	raw := openOne(t)
	a := wrap(raw, "user", memory.ModeInteractive, "u1")
	svc := wrap(raw, "user", memory.ModeService, "")

	mustPut(t, a, "k", "user-copy")
	mustPut(t, svc, "k", "service-copy")
	mustPut(t, raw, "k", "legacy-copy")
	if err := a.Delete("t", "k"); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"user:u1|k", "service|k", "k"} {
		if _, ok := mustGet(t, raw, k); ok {
			t.Fatalf("stratum copy %q must be deleted", k)
		}
	}
}

// ---- merged from scope_prefix_dup_test.go ----
// TestScopedPrefixReturnsEachRowOnce: the prefix path adds a legacy scan with
// the loop's raw prefix. Scoped rows live in the same table under
// "user:<id>|...", so a raw prefix that the caller's scope head starts with
// matched the caller's own rows a second time, and a loop that keys its rows
// by the sender got every row back twice.
func TestScopedPrefixReturnsEachRowOnce(t *testing.T) {
	h := openOne(t)
	alice := wrap(h, "user", memory.ModeInteractive, "u_alice")
	bob := wrap(h, "user", memory.ModeInteractive, "u_bob")
	for _, k := range []string{"user:u_alice|a", "user:u_alice|b", "ui:theme"} {
		if err := alice.Put("t", k, "v", memory.PutOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := bob.Put("t", "user:u_bob|a", "v", memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}
	// A row from before scoping existed, whose key also starts with "u".
	if err := h.Put("t", "upgrade-note", "legacy", memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}

	for prefix, want := range map[string][]string{
		"user:u_alice|": {"user:u_alice|a", "user:u_alice|b"},
		"user:":         {"user:u_alice|a", "user:u_alice|b"},
		"u":             {"ui:theme", "upgrade-note", "user:u_alice|a", "user:u_alice|b"},
		"":              {"ui:theme", "upgrade-note", "user:u_alice|a", "user:u_alice|b"},
	} {
		it, err := alice.Query("t", memory.Query{Kind: "prefix", Prefix: prefix})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for it.Next() {
			got = append(got, it.Record().Key)
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		sort.Strings(got)
		if len(got) != len(want) {
			t.Errorf("prefix %q returned %v; want each of %v once", prefix, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("prefix %q returned %v; want %v", prefix, got, want)
				break
			}
		}
	}
}

// ---- merged from scope_prefix_test.go ----
// TestScopedPrefixCannotBePointedAtAnotherScope: the prefix path runs one range
// query per allowed stratum and then one more for the RAW prefix — and a loop
// chooses that prefix. Passing "user:<someone-else>|" made the extra scan match
// the other user's rows, and those results were stripped but never re-checked,
// so the one path that left isolation to the backend's prefix semantics could
// return a row the caller may not read. Every path re-checks now.
func TestScopedPrefixCannotBePointedAtAnotherScope(t *testing.T) {
	h := openOne(t)
	alice := wrap(h, "user", memory.ModeInteractive, "u_alice")
	bob := wrap(h, "user", memory.ModeInteractive, "u_bob")

	if err := alice.Put("t", "secret", "alice-only", memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := bob.Put("t", "secret", "bob-only", memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}

	// Bob asks for a prefix naming Alice's scope outright.
	it, err := bob.Query("t", memory.Query{Kind: "prefix", Prefix: "user:u_alice|"})
	if err != nil {
		t.Fatal(err)
	}
	for it.Next() {
		t.Fatalf("bob read alice's row through a crafted prefix: %+v", it.Record())
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}

	// The ordinary case still works: each user sees their own row, and only it.
	for name, handle := range map[string]memory.BackendHandle{"alice": alice, "bob": bob} {
		it, err := handle.Query("t", memory.Query{Kind: "prefix", Prefix: "sec"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for it.Next() {
			got = append(got, it.Record().Key)
		}
		if err := it.Err(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != 1 || got[0] != "secret" {
			t.Errorf("%s saw %v; want exactly the own-scope key \"secret\"", name, got)
		}
	}
}

// TestScopedPrefixStillSeesLegacyRows: unscoped rows written before scoping
// existed stay readable — that is the whole reason the raw prefix is in the
// query list, and the filter must not cost it.
func TestScopedPrefixStillSeesLegacyRows(t *testing.T) {
	h := openOne(t)
	// Written straight to the store, as a pre-isolation release would have.
	if err := h.Put("t", "old", "legacy", memory.PutOpts{}); err != nil {
		t.Fatal(err)
	}
	alice := wrap(h, "user", memory.ModeInteractive, "u_alice")

	it, err := alice.Query("t", memory.Query{Kind: "prefix", Prefix: "ol"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for it.Next() {
		got = append(got, it.Record().Key)
	}
	if len(got) != 1 || got[0] != "old" {
		t.Fatalf("alice saw %v; a legacy row must stay readable", got)
	}
}

// ---- merged from scope_generation_test.go ----
func wrapGen(h memory.BackendHandle, user string, gen int64, loc memory.Locality, mode memory.ScopeMode) memory.BackendHandle {
	return memory.WrapScoped(h, "user", mode,
		memory.Caller{ScopeUUID: user, PersonalUUID: user, Locality: loc, Generation: gen},
		memory.PoolScope{})
}

// TestInstanceLocalityIsKeyedByGeneration: when a session moves to another
// instance and comes back, the instance-local store must not hand it the rows
// its earlier life wrote. The generation rides on the scope head, so the
// isolation filter still recognizes the stratum.
func TestInstanceLocalityIsKeyedByGeneration(t *testing.T) {
	raw := openOne(t)
	old := wrapGen(raw, "u1", 1, memory.LocalityInstance, memory.ModeInteractive)
	fresh := wrapGen(raw, "u1", 2, memory.LocalityInstance, memory.ModeInteractive)

	mustPut(t, old, "only-old", "stale")
	if _, ok := mustGet(t, fresh, "only-old"); ok {
		t.Fatal("a new generation read data from the previous one")
	}
	mustPut(t, fresh, "turn:1", "new")
	if v, ok := mustGet(t, fresh, "turn:1"); !ok || v != "new" {
		t.Fatalf("fresh generation read %q ok=%v", v, ok)
	}
	if v, ok := mustGet(t, old, "turn:1"); ok {
		t.Fatalf("the old generation read the new generation's row: %q", v)
	}

	// A prefix scan is the path that would leak if the generation head parsed
	// as legacy: it would be admitted by the filter and returned.
	keys := queryKeys(t, fresh, memory.Query{Kind: "prefix"})
	for _, k := range keys {
		if k == "only-old" {
			t.Fatalf("prefix scan surfaced a previous generation's key: %v", keys)
		}
	}
}

// TestServiceStratumIsKeyedByGeneration: engine work with no user stamp also
// writes per-session state on an instance-local store, and that state is just
// as stale after a move.
func TestServiceStratumIsKeyedByGeneration(t *testing.T) {
	raw := openOne(t)
	old := wrapGen(raw, "", 1, memory.LocalityInstance, memory.ModeService)
	fresh := wrapGen(raw, "", 2, memory.LocalityInstance, memory.ModeService)
	mustPut(t, old, "cursor", "old")
	if _, ok := mustGet(t, fresh, "cursor"); ok {
		t.Fatal("service stratum leaked across generations")
	}
	mustPut(t, fresh, "cursor", "new")
	if v, ok := mustGet(t, fresh, "cursor"); !ok || v != "new" {
		t.Fatalf("fresh service row = %q ok=%v", v, ok)
	}
}

// TestSharedLocalityIgnoresGeneration: a deployment- or region-wide store is
// shared by every instance that can own the session, so it must not be
// partitioned by a generation it was never moved between.
func TestSharedLocalityIgnoresGeneration(t *testing.T) {
	raw := openOne(t)
	old := wrapGen(raw, "u1", 1, memory.LocalityDeployment, memory.ModeInteractive)
	fresh := wrapGen(raw, "u1", 2, memory.LocalityDeployment, memory.ModeInteractive)
	mustPut(t, old, "turn:1", "shared")
	if v, ok := mustGet(t, fresh, "turn:1"); !ok || v != "shared" {
		t.Fatalf("a shared store was partitioned by generation: %q ok=%v", v, ok)
	}
}

func TestLegacyFallbackRejectsScopedKeys(t *testing.T) {
	raw := openOne(t)
	user := wrap(raw, "user", memory.ModeInteractive, "alice")
	for _, key := range []string{"user:bob|note", "pool:other|note", "service|note"} {
		mustPut(t, raw, key, "private")
		if _, ok := mustGet(t, user, key); ok {
			t.Fatalf("legacy lookup accepted %s", key)
		}
		if err := user.Delete("t", key); err != nil {
			t.Fatal(err)
		}
		if _, ok := mustGet(t, raw, key); !ok {
			t.Fatalf("legacy delete removed %s", key)
		}
	}
}

func TestScopedAllAndPrefixWithLimit(t *testing.T) {
	raw := openOne(t)
	alice := wrap(raw, "user", memory.ModeInteractive, "alice")
	bob := wrap(raw, "user", memory.ModeInteractive, "bob")

	mustPut(t, raw, "turn:legacy", "legacy")
	mustPut(t, alice, "turn:1", "a1")
	mustPut(t, bob, "turn:b1", "b1")
	mustPut(t, bob, "turn:b2", "b2")
	mustPut(t, alice, "turn:2", "a2")
	mustPut(t, alice, "turn:3", "a3")

	allKeys := queryKeys(t, alice, memory.Query{Kind: "all", K: 2})
	if len(allKeys) != 2 || allKeys[0] != "turn:3" || allKeys[1] != "turn:2" {
		t.Fatalf("alice all K=2 = %v; want [turn:3 turn:2]", allKeys)
	}

	pfxKeys := queryKeys(t, alice, memory.Query{Kind: "prefix", Prefix: "turn:", K: 2})
	if len(pfxKeys) != 2 || pfxKeys[0] != "turn:3" || pfxKeys[1] != "turn:2" {
		t.Fatalf("alice prefix K=2 = %v; want [turn:3 turn:2]", pfxKeys)
	}

	// Ensure bob's rows never leak and alice can still read legacy when K is large.
	allAlice := queryKeys(t, alice, memory.Query{Kind: "all", K: 10})
	for _, k := range allAlice {
		if k == "turn:b1" || k == "turn:b2" {
			t.Fatalf("bob key %q leaked to alice", k)
		}
	}
	if len(allAlice) != 4 {
		t.Fatalf("alice all K=10 = %v; want 4 keys (3 alice + 1 legacy)", allAlice)
	}
}
