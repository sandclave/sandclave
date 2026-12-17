package session

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sandclave/sandclave/internal/core/execguard"
	"github.com/sandclave/sandclave/internal/core/safety"
)

// TraceEvent is one step of a session's execution, emitted for an observing
// console (the standalone Studio app). It is observability data, not
// authority: nothing reads it back into the runtime.
//
// Kinds:
//
//	turn.start  an inbound message reached the loop (after safety ingress)
//	turn.end    the loop parked on the inbox, finishing the previous turn
//	op.start    an op was dispatched
//	op.end      the op returned (duration, ok/err, usage/tool-call summary)
//	reply       the session egressed a message
//	safety      a filter dropped or rewrote a message
//	error       the loop failed and will restart
//	reload      a hot reload restarted the loop
type TraceEvent struct {
	Seq             int64     `json:"seq"`
	Ts              time.Time `json:"ts"`
	Agent           string    `json:"agent"`
	SessionID       string    `json:"session"`
	OriginOwner     string    `json:"origin_owner,omitempty"`
	Thread          string    `json:"thread,omitempty"`
	Turn            string    `json:"turn,omitempty"`
	Kind            string    `json:"kind"`
	Op              string    `json:"op,omitempty"`
	Tool            string    `json:"tool,omitempty"`
	Model           string    `json:"model,omitempty"`
	Target          string    `json:"target,omitempty"`
	OK              bool      `json:"ok"`
	Err             string    `json:"err,omitempty"`
	DurationMS      int64     `json:"duration_ms,omitempty"`
	TokensIn        int       `json:"tokens_in,omitempty"`
	TokensOut       int       `json:"tokens_out,omitempty"`
	TokensReasoning int       `json:"tokens_reasoning,omitempty"`
	ToolCalls       int       `json:"tool_calls,omitempty"`
	Messages        int       `json:"messages,omitempty"`
	// OK describes host dispatch. A completed command may still exit nonzero.
	ExitCode   *int   `json:"exit_code,omitempty"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	JobState   string `json:"job_state,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	// Operation starts and ends carry the selected input and result separately.
	Capture string `json:"capture,omitempty"`
	Text    string `json:"text,omitempty"`
	// When telemetry explicitly requests full payloads, the local Studio
	// broker still needs only the bounded operation summary.
	localSummary *traceSummary
	// Safety carries a classifier verdict. It never contains message text, so
	// it is emitted regardless of payload capture.
	Safety *safety.SafetyMeta `json:"safety,omitempty"`
}

// Tracer receives execution events. Implementations must be fast and
// non-blocking: they run on the session goroutine (or the op worker), between
// script steps.
type Tracer func(TraceEvent)

// MultiTracer fans TraceEvents out to every non-nil tracer in order. A panic in
// one sink never prevents delivery to the others.
func MultiTracer(tracers ...Tracer) Tracer {
	var active []Tracer
	for _, t := range tracers {
		if t != nil {
			active = append(active, t)
		}
	}
	if len(active) == 0 {
		return nil
	}
	if len(active) == 1 {
		return active[0]
	}
	return func(ev TraceEvent) {
		for _, t := range active {
			func() {
				defer func() { _ = recover() }()
				t(ev)
			}()
		}
	}
}

// maxTraceText bounds any payload captured in a trace event. The ring that
// stores events is bounded too; this keeps one large completion from crowding
// out the metadata of every other step.
const maxTraceText = 16 << 10

func truncateTrace(s string) string {
	return tracePrefix(s, maxTraceText)
}

func tracePrefix(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	i := limit - len("…")
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}

func (ev *TraceEvent) setPayload(text string) {
	ev.Truncated = ev.Truncated || len(text) > maxTraceText
	ev.Text = truncateTrace(text)
}

type traceSummary struct {
	text      string
	truncated bool
}

// WithLocalSummary replaces an exporter's payload before the event enters
// the private desktop trace ring. The summary never goes over the wire.
func (ev TraceEvent) WithLocalSummary() TraceEvent {
	if summary := ev.localSummary; summary != nil {
		ev.Capture, ev.Text, ev.Truncated = "details", summary.text, summary.truncated
		ev.localSummary = nil
	}
	return ev
}

func (ev *TraceEvent) preserveLocalSummary() {
	ev.localSummary = &traceSummary{ev.Text, ev.Truncated}
	ev.Capture, ev.Text, ev.Truncated = "payloads", "", false
}

// trace emits one event. It never lets an observer panic take down a session.
func (a *Actor) trace(ev TraceEvent) {
	if a.Tracer == nil {
		return
	}
	ev.Agent = a.Identity.Agent
	ev.SessionID = a.Identity.SessionID
	if ev.OriginOwner == "" {
		a.originMu.RLock()
		ev.OriginOwner = a.traceOriginOwner
		a.originMu.RUnlock()
	}
	if ev.Ts.IsZero() {
		ev.Ts = time.Now()
	}
	defer func() { _ = recover() }()
	a.Tracer(ev)
}

// traceOpEnd extracts outcome metadata independently of payload capture.
// A malformed provider reply must never affect the operation itself.
func traceOpEnd(ev *TraceEvent, resp string, ok bool) {
	ev.Kind = "op.end"
	ev.OK = ok
	if !ok {
		if ev.Capture == "protected" {
			ev.Err = "sensitive operation failed"
			return
		}
		if resp != "" {
			// Handlers return failures as JSON strings; quote-stripping makes
			// the trace readable without losing a bare error.
			var s string
			if json.Unmarshal([]byte(resp), &s) == nil {
				ev.Err = truncateTrace(traceFreeText(s))
			} else {
				ev.Err = truncateTrace(traceFreeText(resp))
			}
		}
		return
	}
	switch ev.Op {
	case "shell.run", "shell.exec", "shell.start", "shell.status", "shell.cancel":
		var r struct {
			ExitCode    *int   `json:"exit_code"`
			TimedOut    bool   `json:"timed_out"`
			Truncated   bool   `json:"truncated"`
			State       string `json:"state"`
			Environment string `json:"environment"`
		}
		if json.Unmarshal([]byte(resp), &r) == nil {
			ev.JobState, ev.TimedOut, ev.Truncated = r.State, r.TimedOut, r.Truncated
			if r.State == "" || r.State == "finished" {
				ev.ExitCode = r.ExitCode
			}
			if ev.Target == "" {
				ev.Target = tracePrefix(r.Environment, 128)
			}
		}
		if ev.Capture == "details" || ev.Capture == "payloads" {
			ev.setShellResult(resp)
		}
	case "http.request":
		var r struct {
			Status int `json:"status"`
		}
		if json.Unmarshal([]byte(resp), &r) == nil {
			ev.HTTPStatus = r.Status
		}
		if ev.Capture == "payloads" {
			var result map[string]json.RawMessage
			ev.Text = ""
			if json.Unmarshal([]byte(resp), &result) == nil {
				delete(result, "headers")
				ev.setPayload(traceJSON(result))
			}
		}
	case "llm.chat", "llm.stream.next":
		if ev.Capture == "payloads" {
			ev.setPayload(resp)
		}
		var r struct {
			Usage struct {
				Input     int `json:"input"`
				Output    int `json:"output"`
				Reasoning int `json:"reasoning"`
			} `json:"usage"`
			ToolCalls []struct {
				Name string `json:"name"`
			} `json:"tool_calls"`
			FinishReason string `json:"finish_reason"`
		}
		if err := json.Unmarshal([]byte(resp), &r); err == nil {
			ev.TokensIn = r.Usage.Input
			ev.TokensOut = r.Usage.Output
			ev.TokensReasoning = r.Usage.Reasoning
			ev.ToolCalls = len(r.ToolCalls)
			if ev.Capture == "details" && (r.FinishReason != "" || ev.ToolCalls > 0) {
				names := make([]string, 0, ev.ToolCalls)
				for _, call := range r.ToolCalls {
					names = append(names, call.Name)
				}
				ev.setPayload(traceJSON(map[string]any{"finish_reason": r.FinishReason, "requested_tools": names}))
			}
		}
	default:
		if ev.Capture == "payloads" {
			ev.setPayload(resp)
		}
	}
}

// Bound the two streams separately so a long stdout never hides a short
// diagnostic on stderr or leaves the inspector with malformed JSON.
func (ev *TraceEvent) setShellResult(resp string) {
	var result map[string]any
	if json.Unmarshal([]byte(resp), &result) != nil || result == nil {
		ev.setPayload(traceFreeText(resp))
		return
	}
	delete(result, "command") // recorded on the initiating op, not later status calls
	for _, key := range []string{"stdout", "stderr", "error"} {
		if value, ok := result[key].(string); ok {
			result[key] = traceFreeText(value)
		}
	}
	for limit := maxTraceText / 2; ; limit /= 2 {
		text := traceJSON(result)
		if len(text) <= maxTraceText {
			ev.Text = text
			return
		}
		ev.Truncated = true
		if limit < 1024 {
			// An unusually large file delta can itself exceed the event budget.
			result = map[string]any{"stdout": result["stdout"], "stderr": result["stderr"]}
			ev.Text = traceJSON(result)
			return
		}
		for _, key := range []string{"stdout", "stderr"} {
			if value, ok := result[key].(string); ok {
				result[key] = tracePrefix(value, limit)
			}
		}
	}
}

// MetadataOnly strips payloads when a different trace sink enabled capture.
func (ev TraceEvent) MetadataOnly() TraceEvent {
	ev.localSummary = nil
	if ev.Kind != "turn.skip" { // skip reason is always emitted
		ev.Text = ""
	}
	if ev.Capture != "" && ev.Capture != "protected" {
		ev.Capture = "off"
	}
	return ev
}

func traceCapture(op string, full, details bool) string {
	switch op {
	case "credential.get", "os.env", "browser.fill", "browser.type":
		return "protected"
	}
	if details {
		return "details"
	}
	if full {
		return "payloads"
	}
	return "off"
}

// Mask the entire free-form field on common credential markers. Shell quoting,
// pipelines and command substitutions make partial substitutions unreliable.
// Free-form text remains sensitive even with this guard.
var traceSecret = regexp.MustCompile(`(?i)(?:\b(?:bearer|basic)\s+|(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key|credential)["']?\s*(?:[:=]|\s+)|(?:^|\s)(?:-u|--user|--proxy-user)(?:\s|=)|://[^\s/]+@|-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:sk-|ghp_|github_pat_)[A-Za-z0-9_-]{10,})`)

func traceFreeText(s string) string {
	if traceSecret.MatchString(s) {
		return "[REDACTED]"
	}
	return s
}

func traceJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func traceArgs(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	safe := execguard.RedactArgs(args)
	for key, value := range safe {
		if text, ok := value.(string); ok {
			safe[key] = traceFreeText(text)
		}
	}
	return traceJSON(safe)
}

// Use an allowlist. Never serialize Op wholesale: it can contain passwords,
// request headers, environment variables, file bodies or credentials.
func traceOpPayload(op Op, full bool) string {
	fields := map[string]any{}
	add := func(key string, value any) {
		switch value {
		case "", 0, float64(0):
			return
		}
		if text, ok := value.(string); ok {
			value = traceFreeText(text)
		}
		fields[key] = value
	}
	switch {
	case strings.HasPrefix(op.Type, "shell."):
		add("cmd", op.Cmd)
		add("workdir", op.WorkDir)
		add("environment", op.Environment)
		add("project", op.Project)
		add("job_id", op.JobID)
		add("timeout", op.Timeout)
		add("action", op.Action)
		if len(op.Packages) > 0 {
			fields["packages"] = op.Packages
		}
	case op.Type == "http.request" || op.Type == "browser.goto":
		add("method", op.Method)
		if u, err := url.Parse(op.URL); err == nil && u.Host != "" {
			add("url", u.Scheme+"://"+u.Host+u.EscapedPath())
		}
		add("timeout", op.Timeout)
	case strings.HasPrefix(op.Type, "files."):
		add("path", op.Path)
		add("limit", op.Limit)
		add("project", op.Project)
		add("ref", op.Ref)
		add("pattern", op.Pattern)
		add("start_line", op.StartLine)
		add("end_line", op.EndLine)
	case strings.HasPrefix(op.Type, "store."), strings.HasPrefix(op.Type, "memory."), strings.HasPrefix(op.Type, "session.state."):
		add("table", traceOpTarget(op))
		add("key", op.Key)
		add("kind", op.Query.Kind)
		add("prefix", op.Query.Prefix)
		add("query", op.Query.Text)
		add("k", op.Query.K)
	case op.Type == "search.web":
		add("query", op.SearchQuery)
		add("engine", op.Engine)
		add("count", op.Count)
	case strings.HasPrefix(op.Type, "scheduler."):
		add("timer_id", op.TimerID)
		add("cron", op.Cron)
		add("interval", op.Interval)
		add("delay", op.Delay)
	case strings.HasPrefix(op.Type, "browser."):
		add("selector", op.Selector)
		add("timeout_ms", op.TimeoutMS)
	case op.Type == "tools.run":
		return traceArgs(op.Args)
	case op.Type == "agent.request" || op.Type == "agent.send":
		if full {
			return traceArgs(op.Payload)
		}
		// Inter-agent messages can carry entire conversations.
		add("timeout", op.Timeout)
	case strings.HasPrefix(op.Type, "llm.") && !full:
		add("max_tokens", op.MaxTokens)
		add("tool_choice", op.ToolChoice)
		add("thinking", op.Thinking)
		if len(op.Tools) != 0 {
			names := make([]string, len(op.Tools))
			for i, tool := range op.Tools {
				names[i] = tool.Name
			}
			fields["tools"] = names
		}
		if op.Temperature != nil {
			fields["temperature"] = *op.Temperature
		}
	case full:
		switch {
		case op.Text != "":
			return op.Text
		case len(op.Messages) > 0:
			return traceJSON(op.Messages)
		case len(op.Args) > 0:
			return traceArgs(op.Args)
		}
	}
	if len(fields) == 0 {
		return ""
	}
	return traceJSON(fields)
}

// traceOpTarget extracts a safe, low-cardinality target identifier for an op
// (peer agent, spawn profile, channel, memory table, project, credential service,
// or HTTP host without path/query/userinfo).
func traceOpTarget(op Op) string {
	var target string
	switch op.Type {
	case "agent.send", "agent.request":
		target = strings.TrimSpace(op.Address)
	case "agent.spawn":
		target = strings.TrimSpace(op.Profile)
	case "session.push":
		target = strings.TrimSpace(op.Channel)
	case "session.push_user":
		target = strings.TrimSpace(op.UserID)
	case "shell.run", "shell.start", "shell.exec":
		if op.Host != "" {
			target = strings.TrimSpace(op.Host)
		} else {
			target = strings.TrimSpace(op.Environment)
		}
	case "http.request":
		if raw := strings.TrimSpace(op.URL); raw != "" {
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				target = u.Host
			}
		}
	case "credential.get":
		target = strings.TrimSpace(op.CredName)
	default:
		switch {
		case strings.HasPrefix(op.Type, "memory.") || strings.HasPrefix(op.Type, "store."):
			if op.Table != "" {
				target = strings.TrimSpace(op.Table)
			} else {
				target = strings.TrimSpace(op.Query.Table)
			}
		case strings.HasPrefix(op.Type, "files."):
			target = strings.TrimSpace(op.Project)
		}
	}
	if len(target) > 128 {
		return target[:128] + "…"
	}
	return target
}
