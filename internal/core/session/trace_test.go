package session

import (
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
