package session

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/memory"
)

func TestTraceOpTarget(t *testing.T) {
	tests := []struct {
		name string
		op   Op
		want string
	}{
		{
			name: "agent request",
			op:   Op{Type: "agent.request", Address: " agent:worker "},
			want: "agent:worker",
		},
		{
			name: "agent spawn",
			op:   Op{Type: "agent.spawn", Profile: "coder"},
			want: "coder",
		},
		{
			name: "session push",
			op:   Op{Type: "session.push", Channel: "telegram"},
			want: "telegram",
		},
		{
			name: "memory search uses query table",
			op:   Op{Type: "memory.search", Query: memory.Query{Table: "facts"}},
			want: "facts",
		},
		{
			name: "store get uses table",
			op:   Op{Type: "store.get", Table: "prefs"},
			want: "prefs",
		},
		{
			name: "shell run uses environment or host",
			op:   Op{Type: "shell.run", Environment: "python3"},
			want: "python3",
		},
		{
			name: "files read uses project",
			op:   Op{Type: "files.read", Project: "workspace"},
			want: "workspace",
		},
		{
			name: "http request strips userinfo path and query",
			op:   Op{Type: "http.request", URL: "https://user:secret@api.example.com:8443/v1/items?token=abc"},
			want: "api.example.com:8443",
		},
		{
			name: "credential get records service name only",
			op:   Op{Type: "credential.get", CredName: "github_pat"},
			want: "github_pat",
		},
		{
			name: "long target is capped at 128 bytes",
			op:   Op{Type: "agent.send", Address: strings.Repeat("a", 150)},
			want: strings.Repeat("a", 128) + "…",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := traceOpTarget(tt.op); got != tt.want {
				t.Fatalf("traceOpTarget() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTraceOperationInputs(t *testing.T) {
	command := "curl -4 -sS https://example.org | head -c 20"
	op := Op{Type: "shell.run", Cmd: command, Timeout: 10, Packages: []string{"curl"}, WorkDir: "src", ShellEnv: map[string]string{"USER": "hidden"}, Password: "hidden"}
	for _, full := range []bool{false, true} {
		var input struct {
			Cmd, Workdir string
			Timeout      int
			Packages     []string
		}
		got := traceOpPayload(op, full)
		if json.Unmarshal([]byte(got), &input) != nil || input.Cmd != command || input.Workdir != "src" || input.Timeout != 10 || strings.Join(input.Packages, ",") != "curl" || strings.Contains(got, "hidden") {
			t.Fatalf("shell input = %s", got)
		}
	}
	for _, cmd := range []string{"TOKEN=hidden curl example.org", "curl -H 'Authorization: Bearer hidden' example.org", "curl -u user:hidden example.org", "curl https://user:hidden@example.org", "echo --password hidden"} {
		got := traceOpPayload(Op{Type: "shell.run", Cmd: cmd}, false)
		if strings.Contains(got, "hidden") || !strings.Contains(got, "REDACTED") {
			t.Fatalf("unsafe command %s", got)
		}
	}
	for _, tc := range []struct {
		op   Op
		want string
	}{
		{Op{Type: "http.request", Method: "POST", URL: "https://user:hidden@example.org/path?key=hidden#hidden", Headers: map[string]string{"Authorization": "hidden"}}, "https://example.org/path"},
		{Op{Type: "files.write", Path: "readme.md", Content: "hidden"}, "readme.md"},
		{Op{Type: "llm.chat", MaxTokens: 120, Text: "hidden"}, "120"},
		{Op{Type: "tools.run", Args: map[string]any{"nested": map[string]any{"api_key": "hidden"}, "location": "Paris", "cmd": "TOKEN=hidden echo"}}, "Paris"},
	} {
		if text := traceOpPayload(tc.op, false); strings.Contains(text, "hidden") || !strings.Contains(text, tc.want) {
			t.Fatalf("%s input = %s", tc.op.Type, text)
		}
	}
}

func TestTraceOperationResults(t *testing.T) {
	for _, op := range []string{"credential.get", "os.env", "browser.fill", "browser.type"} {
		ev := TraceEvent{Op: op, Capture: traceCapture(op, true, true)}
		traceOpEnd(&ev, `"secret value"`, true)
		if ev.Capture != "protected" || ev.Text != "" {
			t.Fatalf("%s leaked payload", op)
		}
	}
	ev := TraceEvent{Op: "shell.run", Capture: traceCapture("shell.run", false, false)}
	traceOpEnd(&ev, `{"stdout":"hidden","exit_code":1,"timed_out":true,"truncated":true}`, true)
	if !ev.OK || ev.Text != "" || ev.Capture != "off" || ev.ExitCode == nil || *ev.ExitCode != 1 || !ev.TimedOut || !ev.Truncated {
		t.Fatalf("shell metadata = %+v", ev)
	}
	ev = TraceEvent{Op: "shell.start", Capture: "details"}
	traceOpEnd(&ev, `{"command":"hidden","state":"running","exit_code":0}`, true)
	if ev.JobState != "running" || ev.ExitCode != nil || strings.Contains(ev.Text, "hidden") {
		t.Fatalf("running = %+v", ev)
	}
	ev = TraceEvent{Op: "llm.chat", Capture: "details"}
	traceOpEnd(&ev, `{"finish_reason":"tool_calls","usage":{"input":10,"output":2},"text":"hidden","tool_calls":[{"name":"files_list","args":{"path":"hidden"}}]}`, true)
	if ev.ToolCalls != 1 || ev.TokensIn != 10 || ev.TokensOut != 2 || !strings.Contains(ev.Text, "files_list") || strings.Contains(ev.Text, "hidden") {
		t.Fatalf("model summary = %+v", ev)
	}
	ev = TraceEvent{Op: "http.request", Capture: "payloads"}
	traceOpEnd(&ev, `{"status":401,"headers":{"Set-Cookie":"hidden"},"body":"denied"}`, true)
	if ev.HTTPStatus != 401 || strings.Contains(ev.Text, "hidden") || !strings.Contains(ev.Text, "denied") {
		t.Fatalf("http response = %+v", ev)
	}
	ev = TraceEvent{Op: "shell.run", Capture: "details"}
	traceOpEnd(&ev, traceJSON(map[string]any{"stdout": strings.Repeat("你", maxTraceText), "stderr": "diagnostic", "exit_code": 0}), true)
	var result struct{ Stdout, Stderr string }
	if !ev.Truncated || ev.ExitCode == nil || *ev.ExitCode != 0 || len(ev.Text) > maxTraceText || json.Unmarshal([]byte(ev.Text), &result) != nil || result.Stderr != "diagnostic" || !strings.HasSuffix(result.Stdout, "…") || strings.Contains(result.Stdout, "�") {
		t.Fatal("lost diagnostic or malformed bounded shell output")
	}
	ev = TraceEvent{Op: "shell.run", Capture: "details"}
	traceOpEnd(&ev, `{"stdout":"API_KEY=hidden","stderr":"safe diagnostic","exit_code":2}`, true)
	if strings.Contains(ev.Text, "hidden") || !strings.Contains(ev.Text, "safe diagnostic") {
		t.Fatalf("redacted streams = %s", ev.Text)
	}
}

func TestDetailModeExcludesConversationPayloads(t *testing.T) {
	for _, op := range []Op{
		{Type: "llm.chat", Messages: []ChatMessage{{Role: "user", Content: "private prompt"}}},
		{Type: "agent.send", Payload: map[string]any{"text": "private message"}},
		{Type: "session.send", Text: "private reply"},
	} {
		if text := traceOpPayload(op, false); strings.Contains(text, "private") {
			t.Fatalf("%s recorded a conversation in details mode", op.Type)
		}
		if text := traceOpPayload(op, true); !strings.Contains(text, "private") {
			t.Fatalf("%s did not honor explicit payload capture", op.Type)
		}
	}
}
