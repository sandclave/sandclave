// Package looptest runs a script loop against a scenario without a model, a
// network, a store, or a running engine. It is the offline half of
// `sandclave loop test`: the actor is real, the loop is real, and the
// dependencies (LLM, tools, scheduler, channels) are deterministic fakes.
//
// A scenario is deliberately data, not Go: the same file works in a local
// checkout and in CI.
package looptest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/caps"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/memory"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/safety"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

// Scenario is the YAML shape. Loop or LoopSource is required.
type Scenario struct {
	Agent        string            `yaml:"agent"`
	Loop         string            `yaml:"loop"`
	LoopSource   string            `yaml:"loop_source,omitempty"`
	Instructions string            `yaml:"instructions"`
	Model        string            `yaml:"model"`
	Safety       string            `yaml:"safety,omitempty"` // ""|"none" | "default"
	Extras       map[string]any    `yaml:"extras,omitempty"`
	Shell        map[string]any    `yaml:"shell,omitempty"`
	Packages     map[string]string `yaml:"packages"`
	Timeout      string            `yaml:"timeout"`
	Messages     []Input           `yaml:"messages"`
	LLM          []LLMReply        `yaml:"llm"`
	Tools        map[string]any    `yaml:"tools"`
	// Ops maps an op type to a canned JSON response for ops the harness does
	// not model (http.request, store.*, files.*, ...).
	Ops map[string]string `yaml:"ops"`
	// Expect is the exact ordered list of sends the loop must produce.
	Expect []string `yaml:"expect"`
	// ExpectContains is an ordered list of substrings; each must appear in
	// some send after the previous match.
	ExpectContains []string `yaml:"expect_contains"`
	// ExpectOps is the ordered list of op types the loop must invoke.
	ExpectOps      []string `yaml:"expect_ops"`
	ExpectOpsExact []string `yaml:"expect_ops_exact"`
	ForbidOps      []string `yaml:"forbid_ops"`
	ExpectError    string   `yaml:"expect_error"`

	// baseDir is the scenario file's directory; relative loop and package
	// paths resolve against it, so a scenario works from any CWD.
	baseDir string
	// Isolated disables host packages and plugins.dir support shadows (for cells).
	Isolated bool `yaml:"-"`
}

type Input struct {
	Type    string         `yaml:"type,omitempty"`
	From    string         `yaml:"from"`
	Text    string         `yaml:"text"`
	Channel string         `yaml:"channel,omitempty"`
	Payload map[string]any `yaml:"payload,omitempty"`
}

type LLMUsage struct {
	Input     int `yaml:"input" json:"input,omitempty"`
	Output    int `yaml:"output" json:"output,omitempty"`
	Reasoning int `yaml:"reasoning" json:"reasoning,omitempty"`
}

type LLMReply struct {
	Match     string           `yaml:"match"`
	Text      string           `yaml:"text"`
	ToolCalls []map[string]any `yaml:"tool_calls"`
	Usage     *LLMUsage        `yaml:"usage,omitempty"`
}

// AssertionResult captures one evaluated scenario expectation.
type AssertionResult struct {
	Kind     string `json:"kind"` // scenario assertion key or runtime
	Index    int    `json:"index"`
	Expected string `json:"expected"`
	Actual   string `json:"actual,omitempty"`
	OK       bool   `json:"ok"`
	Err      string `json:"err,omitempty"`
}

// Result holds the structured outcome, outputs, assertion checks, and full
// execution trace of a scenario run.
type Result struct {
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
	Agent      string   `json:"agent,omitempty"`
	Loop       string   `json:"loop,omitempty"`
	Model      string   `json:"model,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Sends      []string `json:"sends"`
	Ops        []string `json:"ops"`
	// One-based YAML rule number per call, zero for a miss. Omitted when
	// there are no explicit model fixtures. No input or reply text is copied.
	LLMRules   []int                `json:"llm_rules,omitempty"`
	Assertions []AssertionResult    `json:"assertions"`
	Events     []session.TraceEvent `json:"events"`
}

// Run executes a scenario and returns a readable failure. It never panics on a
// loop error: the actor logs it and the expectation check reports what the
// loop actually produced.
func Run(sc *Scenario, out io.Writer) error {
	res, err := RunWithResult(context.Background(), sc)
	if err != nil {
		return err
	}
	if !res.OK {
		// Keep secondary failures compact. In particular, never repeat the
		// complete set of sent messages for every unmet substring assertion.
		var failed []string
		for _, a := range res.Assertions {
			if !a.OK && a.Err != res.Error {
				failed = append(failed, fmt.Sprintf("%s[%d]", a.Kind, a.Index))
			}
		}
		if len(failed) > 0 {
			return fmt.Errorf("%s\n  also failed: %s (use -json for details)", res.Error, strings.Join(failed, ", "))
		}
		return fmt.Errorf("%s", res.Error)
	}
	if out != nil {
		fmt.Fprintf(out, "ok: %s (%d sends, %d ops)\n", first(sc.Loop, res.Agent), len(res.Sends), len(res.Ops))
		if len(res.LLMRules) > 0 {
			fmt.Fprintf(out, "  llm rules in call order: %v\n", res.LLMRules)
		}
		for _, s := range res.Sends {
			fmt.Fprintf(out, "  -> %s\n", s)
		}
	}
	return nil
}

// Populate the shared Wasm compilation cache before starting the first
// message deadline. Only the trusted prelude runs here, never scenario code.
var prepareVM = sync.OnceValue(func() error {
	st := vm.New(0)
	defer st.Close()
	return st.LoadBase()
})

// RunWithResult executes a scenario and returns structured sends, ops,
// assertion outcomes, and captured session trace events.
func RunWithResult(ctx context.Context, sc *Scenario) (*Result, error) {
	if sc == nil {
		return nil, fmt.Errorf("scenario is nil")
	}
	if strings.TrimSpace(sc.Loop) == "" && strings.TrimSpace(sc.LoopSource) == "" {
		return nil, fmt.Errorf("scenario: loop or loop_source is required")
	}
	msgs := append([]Input(nil), sc.Messages...)
	if len(msgs) == 0 {
		msgs = []Input{{From: "tester", Text: "hello"}}
	}
	timeout := 3 * time.Second
	if sc.Timeout != "" {
		d, err := time.ParseDuration(sc.Timeout)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("scenario: timeout %q is not a positive duration", sc.Timeout)
		}
		timeout = d
	}

	var safeProfile *safety.Profile
	switch strings.ToLower(strings.TrimSpace(sc.Safety)) {
	case "", "none":
		safeProfile = safety.None
	case "default":
		safeProfile = safety.DefaultProfile()
	default:
		return nil, fmt.Errorf("scenario: unknown safety profile %q (want none or default)", sc.Safety)
	}

	if sc.Isolated {
		if sc.Packages != nil {
			return nil, fmt.Errorf("host packages are unavailable in isolated mode")
		}
		if strings.TrimSpace(sc.LoopSource) == "" {
			return nil, fmt.Errorf("scenario: loop_source is required in isolated mode")
		}
	}

	var pkgs map[string]string
	if sc.Packages != nil {
		pkgs = make(map[string]string, len(sc.Packages))
		for name, dir := range sc.Packages {
			pkgs[name] = resolve(dir, sc.baseDir)
		}
	}

	var (
		src   string
		watch string
		err   error
	)
	switch {
	case sc.Isolated:
		name := first(sc.Loop, "inline.ts")
		src, err = scriptpkg.ResolveVirtualSource(name, sc.LoopSource, nil)
		if err != nil {
			return nil, fmt.Errorf("loop: %w", err)
		}
	case pkgs != nil && strings.TrimSpace(sc.LoopSource) != "":
		name := first(sc.Loop, "inline.ts")
		src, err = scriptpkg.ResolveSourceWithPackages(name, sc.LoopSource, pkgs)
		if err != nil {
			return nil, fmt.Errorf("loop: %w", err)
		}
	case pkgs != nil:
		loopRef := resolve(sc.Loop, sc.baseDir)
		src, watch, err = scriptpkg.ResolveWithPackages(loopRef, pkgs)
		if err != nil {
			return nil, fmt.Errorf("loop: %w", err)
		}
	case strings.TrimSpace(sc.LoopSource) != "":
		name := first(sc.Loop, "inline.ts")
		src, err = scriptpkg.ResolveSource(name, sc.LoopSource)
		if err != nil {
			return nil, fmt.Errorf("loop: %w", err)
		}
	default:
		loopRef := resolve(sc.Loop, sc.baseDir)
		src, watch, err = scriptpkg.Resolve(loopRef)
		if err != nil {
			return nil, fmt.Errorf("loop: %w", err)
		}
	}
	var support []string
	if sc.Isolated {
		support, err = scriptpkg.BuiltinSupportChunks()
	} else {
		support, err = scriptpkg.SupportChunks()
	}
	if err != nil {
		return nil, fmt.Errorf("support chunks: %w", err)
	}

	for i, in := range msgs {
		switch strings.TrimSpace(in.Type) {
		case "", "user", "shell.result", "request":
		case "timer":
			if raw, exists := in.Payload["timer_id"]; exists {
				if id, ok := raw.(string); !ok || strings.TrimSpace(id) == "" {
					return nil, fmt.Errorf("messages[%d]: payload.timer_id must be a nonblank string", i)
				}
			}
		default:
			return nil, fmt.Errorf("messages[%d]: unsupported input type %q (supported: user, shell.result, timer, request)", i, in.Type)
		}
	}

	if ctx.Err() == nil {
		if err := prepareVM(); err != nil {
			return nil, fmt.Errorf("scenario VM: %w", err)
		}
	}
	started := time.Now()
	rec := &recorder{}
	handlers, ops := scenarioHandlers(sc, rec)
	tc := &traceCollector{ops: ops, completed: make(chan struct{}, 1)}
	info := &session.Info{
		Name: first(sc.Agent, "scenario"),
		Memory: &memory.AgentMemory{Stores: map[string]memory.StoreBinding{
			"dialogue": {Table: "dialogue"},
			"facts":    {Table: "facts"},
		}},
		Model:        first(sc.Model, "test-model"),
		Instructions: &session.StringBox{},
		Extras:       sc.Extras,
		Shell:        sc.Shell,
	}
	info.Instructions.Store(sc.Instructions)
	identity := session.Identity{
		SessionID:    "looptest",
		Agent:        info.Name,
		Capabilities: map[string]bool{"channel.push": true},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	agents := scenarioAgents{reply: sc.Ops["agent.request"], ops: ops, rec: rec, requests: make(map[string]bool)}
	for i, m := range msgs {
		if strings.TrimSpace(m.Type) == "request" {
			agents.requests[fmt.Sprintf("mock-request-%d", i)] = true
		}
	}
	a := session.New("looptest", identity, info, rec,
		agents, nil, noUsers{}, safety.New(safeProfile), handlers, pool.New(2), log)
	if pkgs == nil && !sc.Isolated {
		a.LoopFile = watch
	}
	a.LoopSrc = src
	a.SupportSrcs = support
	// A context deadline alone cannot interrupt JS that never yields.
	// Keep each VM slice bounded even when the scenario allows long waits.
	a.SliceTimeout = min(timeout, 3*time.Second)
	a.TurnTimeout = timeout
	a.TracePayloads = true
	a.Tracer = tc.record

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); a.Run(runCtx) }()
	var failure error

	for i, in := range msgs {
		turnID := fmt.Sprintf("scenario-%d", i)
		turnCtx, stop := context.WithTimeout(runCtx, timeout)
		select {
		case a.Mailbox <- buildSyntheticInputMessage(i, turnID, in):
		case <-done:
		case <-turnCtx.Done():
		}
		select {
		case <-tc.completed:
		case <-done:
		case <-turnCtx.Done():
		}
		if turnCtx.Err() != nil {
			failure = fmt.Errorf("message %d (timeout %s): %w", i+1, timeout, turnCtx.Err())
		} else if !tc.turnDone(turnID) && tc.errCount() == 0 {
			failure = fmt.Errorf("message %d: actor stopped before completing turn", i+1)
		}
		stop()
		if failure != nil || tc.errCount() > 0 {
			break
		}
	}
	cancel()
	<-done

	sends := rec.sendsSnapshot()
	gotOps, rules := ops.snapshot()
	events := tc.snapshot()
	if sends == nil {
		sends = []string{}
	}
	if gotOps == nil {
		gotOps = []string{}
	}
	if events == nil {
		events = []session.TraceEvent{}
	}

	assertions, firstErr := evalAssertions(sc, sends, gotOps, events)
	// Standard turns can catch a model error and send a generic reply. A bad
	// fixture must still fail the scenario, even if that reply was expected.
	if missed := slices.Index(rules, 0); missed >= 0 {
		firstErr = fmt.Errorf("llm.chat call %d: %s", missed+1, noReplyMatch)
		assertions = append(assertions, AssertionResult{
			Kind: "llm.match", Index: missed, Expected: "matching or unconditional reply",
			Actual: "no match", Err: firstErr.Error(),
		})
	}
	if failure != nil {
		assertions = append(assertions, AssertionResult{Kind: "runtime", Expected: "completed turn", Err: failure.Error()})
		firstErr = failure
	}
	if assertions == nil {
		assertions = []AssertionResult{}
	}
	res := &Result{
		OK:         firstErr == nil,
		Agent:      info.Name,
		Loop:       sc.Loop,
		Model:      info.Model,
		DurationMS: time.Since(started).Milliseconds(),
		Sends:      sends,
		Ops:        gotOps,
		LLMRules:   rules,
		Assertions: assertions,
		Events:     events,
	}
	if firstErr != nil {
		res.Error = firstErr.Error()
	}
	return res, nil
}

func evalAssertions(sc *Scenario, sends, ops []string, events []session.TraceEvent) ([]AssertionResult, error) {
	var out []AssertionResult
	var firstErr error
	recordErr := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}

	// Lead with the underlying loop exception before reporting missing sends or ops.
	check := func(kind string, index int, expected, actual string, ok bool) {
		ar := AssertionResult{Kind: kind, Index: index, Expected: expected, Actual: actual, OK: ok}
		if !ok {
			err := fmt.Errorf("%s: expected %s, got %s", kind, expected, actual)
			ar.Err = err.Error()
			recordErr(err)
		}
		out = append(out, ar)
	}
	var loopErr string
	for _, ev := range events {
		if ev.Kind == "error" {
			loopErr = first(ev.Err, "unknown loop error")
			break
		}
	}
	if sc.ExpectError != "" {
		check("expect_error", 0, sc.ExpectError, loopErr, strings.Contains(loopErr, sc.ExpectError))
	} else if loopErr != "" {
		check("runtime", 0, "no loop errors", loopErr, false)
	}

	if sc.Expect != nil {
		if len(sends) != len(sc.Expect) {
			err := fmt.Errorf("expected %d send(s), got %d: %q", len(sc.Expect), len(sends), sends)
			recordErr(err)
			out = append(out, AssertionResult{
				Kind:     "expect",
				Index:    0,
				Expected: fmt.Sprintf("%d send(s)", len(sc.Expect)),
				Actual:   fmt.Sprintf("%d send(s)", len(sends)),
				OK:       false,
				Err:      err.Error(),
			})
		} else if len(sc.Expect) == 0 {
			check("expect", 0, "0 send(s)", "0 send(s)", true)
		} else {
			for i, exp := range sc.Expect {
				ok := strings.TrimSpace(sends[i]) == strings.TrimSpace(exp)
				ar := AssertionResult{
					Kind:     "expect",
					Index:    i,
					Expected: exp,
					Actual:   sends[i],
					OK:       ok,
				}
				if !ok {
					err := fmt.Errorf("send %d: expected %q, got %q", i+1, exp, sends[i])
					recordErr(err)
					ar.Err = err.Error()
				}
				out = append(out, ar)
			}
		}
	}

	cursor := 0
	for i, want := range sc.ExpectContains {
		found := false
		for cursor < len(sends) {
			if strings.Contains(sends[cursor], want) {
				found = true
				cursor++
				break
			}
			cursor++
		}
		ar := AssertionResult{
			Kind:     "expect_contains",
			Index:    i,
			Expected: want,
			OK:       found,
		}
		if !found {
			err := fmt.Errorf("no send contains %q (got %q)", want, sends)
			recordErr(err)
			ar.Actual = strings.Join(sends, "\n")
			ar.Err = err.Error()
		}
		out = append(out, ar)
	}

	j := 0
	for i, want := range sc.ExpectOps {
		for j < len(ops) && ops[j] != want {
			j++
		}
		found := j < len(ops)
		if found {
			j++
		}
		ar := AssertionResult{
			Kind:     "expect_ops",
			Index:    i,
			Expected: want,
			OK:       found,
		}
		if !found {
			err := fmt.Errorf("expected op %q; saw %v", want, ops)
			recordErr(err)
			ar.Actual = strings.Join(ops, ", ")
			ar.Err = err.Error()
		}
		out = append(out, ar)
	}

	if sc.ExpectOpsExact != nil {
		check("expect_ops_exact", 0, fmt.Sprint(sc.ExpectOpsExact), fmt.Sprint(ops), slices.Equal(ops, sc.ExpectOpsExact))
	}
	for i, op := range sc.ForbidOps {
		check("forbid_ops", i, "no "+op, fmt.Sprint(ops), !slices.Contains(ops, op))
	}
	return out, firstErr
}

type traceCollector struct {
	seq       atomic.Int64
	mu        sync.Mutex
	events    []session.TraceEvent
	ended     map[string]bool
	errs      int
	completed chan struct{}
	ops       *opLog
}

func (c *traceCollector) record(ev session.TraceEvent) {
	ev.Seq = c.seq.Add(1)
	if ev.Kind == "turn.skip" && c.ops != nil {
		c.ops.add("session.skip")
	}
	c.mu.Lock()
	if c.ended == nil {
		c.ended = map[string]bool{}
	}
	c.events = append(c.events, ev)
	if ev.Kind == "turn.end" && ev.Turn != "" {
		c.ended[ev.Turn] = true
	}
	if ev.Kind == "error" {
		c.errs++
	}
	if ev.Kind == "turn.end" || ev.Kind == "error" {
		select {
		case c.completed <- struct{}{}:
		default:
		}
	}
	c.mu.Unlock()
}

func (c *traceCollector) turnDone(turn string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ended[turn]
}

func (c *traceCollector) errCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.errs
}

func (c *traceCollector) snapshot() []session.TraceEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]session.TraceEvent(nil), c.events...)
}

type recorder struct {
	mu    sync.Mutex
	sends []string
}

func (r *recorder) Send(channel, replyTo, text string, attachments []media.Part) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sends = append(r.sends, text)
	return nil
}

// SendReply records a structured answer the same way as Send: a scenario's
// expect list is about the text the loop produced.
func (r *recorder) SendReply(channel, replyTo string, rep gateway.Reply) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sends = append(r.sends, rep.Text)
	return nil
}

func (r *recorder) SendDelta(channel, replyTo, text string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sends = append(r.sends, text)
	return nil
}

func (r *recorder) EndTurn(channel, replyTo string, err error) {}

func (r *recorder) sendsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.sends...)
}

type opLog struct {
	mu    sync.Mutex
	list  []string
	rules []int
}

func (o *opLog) add(kind string) {
	o.mu.Lock()
	o.list = append(o.list, kind)
	o.mu.Unlock()
}

func (o *opLog) chat(rule int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.list = append(o.list, "llm.chat")
	if rule >= 0 {
		o.rules = append(o.rules, rule)
	}
}

func (o *opLog) snapshot() ([]string, []int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.list), slices.Clone(o.rules)
}

// scenarioHandlers builds the deterministic op surface. A loop that calls an
// op with no canned response gets a clear error rather than a hang or a real
// network request.
func scenarioHandlers(sc *Scenario, rec *recorder) (map[string]session.OpHandler, *opLog) {
	log := &opLog{}
	fail := func(kind string) (string, bool) {
		b, _ := json.Marshal(map[string]any{
			"error": "looptest: op " + kind + " is not stubbed; add it under ops: or use a tool",
		})
		return string(b), false
	}
	ok := func(v any) (string, bool) {
		b, err := json.Marshal(v)
		if err != nil {
			return fail("encode")
		}
		return string(b), true
	}
	handlers := map[string]session.OpHandler{
		"llm.chat": func(ctx context.Context, op session.Op) (string, bool) {
			reply, rule := pickReply(sc.LLM, op.Messages)
			log.chat(rule)
			if rule == 0 {
				b, _ := json.Marshal(noReplyMatch)
				return string(b), false
			}
			payload := map[string]any{"text": reply.Text, "tool_calls": reply.ToolCalls}
			if reply.Usage != nil {
				payload["usage"] = reply.Usage
			}
			return ok(payload)
		},
		"tools.list": func(ctx context.Context, op session.Op) (string, bool) {
			log.add(op.Type)
			names := make([]map[string]any, 0, len(sc.Tools))
			for name := range sc.Tools {
				names = append(names, map[string]any{
					"type": "function",
					"function": map[string]any{
						"name":        name,
						"description": "scenario tool",
						"parameters":  map[string]any{"type": "object"},
					},
				})
			}
			return ok(names)
		},
		"tools.declared": func(ctx context.Context, op session.Op) (string, bool) {
			visible := make(map[string]bool, len(op.ToolNames))
			for _, name := range op.ToolNames {
				visible[name] = true
			}
			return ok(map[string]any{
				"visible":   visible,
				"overrides": map[string]any{},
			})
		},
		"tools.run": func(ctx context.Context, op session.Op) (string, bool) {
			log.add(op.Type)
			v, found := sc.Tools[op.Tool]
			if !found {
				return fail("tools.run " + op.Tool)
			}
			return ok(v)
		},
	}
	// Keep both conversational stores bounded and local to this scenario.
	// Synthetic senders have no UUID. Separate them by channel and sender.
	type record struct {
		Key   string `json:"key"`
		Value any    `json:"value"`
		owner [2]string
	}
	owner := func(ctx context.Context) [2]string {
		if msg := session.TurnMessageFromCtx(ctx); msg != nil {
			return [2]string{msg.Channel, msg.From}
		}
		return [2]string{}
	}
	stores := map[string][]record{"dialogue": nil, "facts": nil}
	handlers["store.put"] = func(ctx context.Context, op session.Op) (string, bool) {
		log.add(op.Type)
		if op.Table == "facts" || (op.Table == "dialogue" && strings.HasPrefix(op.Key, "turn:")) {
			rows, sender := stores[op.Table], owner(ctx)
			for i, r := range rows {
				if r.Key == op.Key && r.owner == sender {
					rows = slices.Delete(rows, i, i+1)
					break
				}
			}
			rows = append(rows, record{op.Key, op.Value, sender})
			if len(rows) > 100 {
				rows = slices.Delete(rows, 0, 1)
			}
			stores[op.Table] = rows
		}
		return ok(map[string]bool{"ok": true})
	}
	handlers["store.query"] = func(ctx context.Context, op session.Op) (string, bool) {
		log.add(op.Type)
		q := op.Query
		// Fact mocks use literal substring matching, not a SQL search engine.
		match := func(r record) bool { return strings.HasPrefix(r.Key, q.Prefix) }
		if q.Table == "facts" && q.Kind == "text" {
			needle := strings.ToLower(q.Text)
			match = func(r record) bool {
				value, _ := r.Value.(map[string]any)
				text, _ := value["text"].(string)
				return needle != "" && strings.Contains(strings.ToLower(text), needle)
			}
		} else if q.Table != "dialogue" || q.Kind != "prefix" {
			return ok([]any{})
		}
		rows, sender := stores[q.Table], owner(ctx)
		hits := []record{}
		for i := len(rows) - 1; i >= 0; i-- {
			if r := rows[i]; r.owner == sender && match(r) {
				hits = append(hits, r)
				if q.K > 0 && len(hits) >= q.K {
					break
				}
			}
		}
		return ok(map[string]any{"records": hits})
	}
	for kind, response := range sc.Ops {
		kind, response := kind, response
		handlers[kind] = func(ctx context.Context, op session.Op) (string, bool) {
			log.add(op.Type)
			return response, true
		}
	}
	// A few read-only ops are safe to answer generically; anything else is
	// explicit in the scenario.
	for _, kind := range []string{"store.list", "store.scopes", "memory.recall", "files.list", "files.projects"} {
		if _, exists := handlers[kind]; !exists {
			handlers[kind] = func(ctx context.Context, op session.Op) (string, bool) {
				log.add(op.Type)
				return ok([]any{})
			}
		}
	}
	if _, exists := handlers["search.engines"]; !exists {
		handlers["search.engines"] = func(ctx context.Context, op session.Op) (string, bool) {
			log.add(op.Type)
			return ok(map[string]any{"engines": []string{}, "default": ""})
		}
	}
	// Timers are registered in call order and only tick on synthetic input.
	// Keep the counter local to this run, including when a scenario is repeated.
	var timerSeq atomic.Uint64
	for _, kind := range []string{"scheduler.every", "scheduler.after", "scheduler.cron"} {
		if _, exists := handlers[kind]; !exists {
			handlers[kind] = func(ctx context.Context, op session.Op) (string, bool) {
				log.add(op.Type)
				return ok(map[string]any{"ok": true, "id": scenarioTimerID(timerSeq.Add(1))})
			}
		}
	}
	for _, kind := range []string{"store.delete", "memory.write", "files.put", "files.patch", "files.delete", "files.commit", "files.checkout", "files.scratch.put", "files.scratch.patch", "scheduler.cancel"} {
		if _, exists := handlers[kind]; !exists {
			handlers[kind] = func(ctx context.Context, op session.Op) (string, bool) {
				log.add(op.Type)
				return ok(map[string]bool{"ok": true})
			}
		}
	}
	// Exercise the same JSON responses, key validation and limits as live
	// sessions. Explicit ops fixtures still take precedence.
	state := caps.SessionStateHandlers{Store: &scenarioRows{rows: make(map[string]string)}}
	for kind, handle := range state.Handlers() {
		if _, exists := handlers[kind]; !exists {
			handlers[kind] = func(ctx context.Context, op session.Op) (string, bool) {
				log.add(op.Type)
				return handle(ctx, op)
			}
		}
	}
	_ = rec
	return handlers, log
}

const noReplyMatch = "no llm mock matched the input. Check match values or add an llm entry without match for a fallback."

// The second value is the one-based rule number, 0 on a miss, or -1 for
// the built-in reply in scenarios that do not configure any model rules.
func pickReply(replies []LLMReply, messages []session.ChatMessage) (LLMReply, int) {
	if len(replies) == 0 {
		return LLMReply{Text: "scenario reply"}, -1
	}
	for i, r := range replies {
		if r.Match == "" {
			continue
		}
		for _, m := range messages {
			if strings.Contains(m.Content, r.Match) {
				return r, i + 1
			}
		}
	}
	for i, r := range replies {
		if r.Match == "" {
			return r, i + 1
		}
	}
	return LLMReply{}, 0
}

func first(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// Only explicit canned replies are available. No other session is contacted.
type scenarioAgents struct {
	rec      *recorder
	requests map[string]bool
	reply    string
	ops      *opLog
}

func (scenarioAgents) Send(context.Context, session.Identity, string, map[string]any) error {
	return fmt.Errorf("looptest: agent.send is not available in a scenario")
}
func (a scenarioAgents) Request(context.Context, session.Identity, string, map[string]any, time.Duration) (session.Message, error) {
	if a.reply == "" {
		return session.Message{}, fmt.Errorf("looptest: agent.request requires a canned reply under ops")
	}
	a.ops.add("agent.request")
	var reply session.Message
	if err := json.Unmarshal([]byte(a.reply), &reply); err != nil {
		return session.Message{}, fmt.Errorf("looptest: invalid agent.request reply: %w", err)
	}
	return reply, nil
}
func (a scenarioAgents) Reply(_ context.Context, _ session.Identity, id string, payload map[string]any) error {
	if !a.requests[id] {
		return fmt.Errorf("looptest: unknown or completed mock request")
	}
	delete(a.requests, id)
	a.ops.add("agent.reply")
	text, ok := payload["text"].(string)
	if !ok {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		text = string(b)
	}
	return a.rec.Send("mock", "", text, nil)
}
func (scenarioAgents) Spawn(context.Context, session.Identity, string, map[string]any) (session.SpawnResult, error) {
	return session.SpawnResult{}, fmt.Errorf("looptest: agent.spawn is not available in a scenario")
}
func (scenarioAgents) List(session.Identity) []session.AgentSummary { return nil }

func scenarioTimerID(index uint64) string { return fmt.Sprintf("scenario-timer-%d", index) }

type noUsers struct{}

func (noUsers) LookupUser(string) (string, string, bool) { return "", "", false }

// Load parses a scenario from bytes. Relative paths resolve against the
// process CWD; LoadFile resolves them against the scenario's directory.
func Load(b []byte) (*Scenario, error) {
	return LoadFile("", b)
}

// LoadFile parses a scenario file and anchors its relative paths to the file's
// directory.
func LoadFile(path string, b []byte) (*Scenario, error) {
	var sc Scenario
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&sc); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("scenario: expected one YAML document")
	}
	if path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		sc.baseDir = filepath.Dir(abs)
	}
	return &sc, nil
}

// resolve joins a relative path to base unless it is absolute or a namespaced
// reference (plugin:, package:).
func resolve(p, base string) string {
	if p == "" || base == "" || filepath.IsAbs(p) ||
		strings.HasPrefix(p, "plugin:") || strings.HasPrefix(p, "package:") {
		return p
	}
	return filepath.Join(base, p)
}

func buildSyntheticInputMessage(idx int, turnID string, in Input) session.Message {
	now := time.Now().Unix()
	// Synthetic events have harness-owned identifiers and no maintenance,
	// user, or tenant identity. Never accept provenance from a scenario.
	switch strings.TrimSpace(in.Type) {
	case "timer":
		id, ok := in.Payload["timer_id"].(string)
		if !ok {
			id = scenarioTimerID(1)
		}
		return session.Message{ID: turnID, Type: "timer", From: "system:scheduler", Ts: now, Payload: map[string]any{"timer_id": id}, Provenance: &session.Provenance{Kind: "timer", Principal: "session:looptest"}}
	case "request":
		payload := in.Payload
		if payload == nil {
			payload = map[string]any{"text": in.Text}
		}
		return session.Message{ID: turnID, Type: "agent", From: "agent:mock", Ts: now, Payload: payload, Provenance: &session.Provenance{Kind: "agent", Principal: "session:looptest", RequestID: fmt.Sprintf("mock-request-%d", idx)}}
	}
	if strings.TrimSpace(in.Type) == "shell.result" {
		payload := make(map[string]any, len(in.Payload)+11)
		for k, v := range in.Payload {
			payload[k] = v
		}
		if _, ok := payload["ok"]; !ok {
			payload["ok"] = true
		}
		if _, ok := payload["id"]; !ok {
			payload["id"] = fmt.Sprintf("job-%d", idx)
		}
		if _, ok := payload["state"]; !ok {
			payload["state"] = "finished"
		}
		if _, ok := payload["project"]; !ok {
			payload["project"] = "workspace"
		}
		if _, ok := payload["command"]; !ok {
			payload["command"] = ""
		}
		if _, ok := payload["started_at"]; !ok {
			payload["started_at"] = now
		}
		if _, ok := payload["stdout"]; !ok {
			payload["stdout"] = ""
		}
		if _, ok := payload["stderr"]; !ok {
			payload["stderr"] = ""
		}
		if _, ok := payload["exit_code"]; !ok {
			payload["exit_code"] = 0
		}
		if _, ok := payload["timed_out"]; !ok {
			payload["timed_out"] = false
		}
		if _, ok := payload["truncated"]; !ok {
			payload["truncated"] = false
		}
		if _, ok := payload["duration_ms"]; !ok {
			payload["duration_ms"] = int64(0)
		}
		return session.Message{
			ID:      turnID,
			Type:    "shell.result",
			From:    "system:shell",
			Payload: payload,
			Ts:      now,
			Provenance: &session.Provenance{
				Kind:      "shell",
				Principal: "session:looptest",
			},
		}
	}
	from := in.From
	if from == "" {
		from = "tester"
	}
	return session.Message{
		ID:      turnID,
		Type:    "user",
		From:    "user:" + from,
		Text:    in.Text,
		Channel: first(in.Channel, "test"),
		ReplyTo: "reply",
		Payload: in.Payload,
		Ts:      now,
	}
}
