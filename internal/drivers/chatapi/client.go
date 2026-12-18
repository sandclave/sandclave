package chatapi

import (
	"cmp"
	"net/http"
	"strings"

	"github.com/sandclave/sandclave/internal/core/chatreq"
)

// The allowlisted hints affect grouping only. Never forward arbitrary headers,
// or derive the authenticated caller from client metadata.
func identifyClient(req *chatreq.Request, h http.Header, messages bool) {
	get := func(name string) string { return strings.TrimSpace(h.Get(name)) }
	c := chatreq.Client{Name: "openai", Protocol: "chat.completions", Purpose: "main"}
	if messages {
		c.Name, c.Protocol = "anthropic", "messages"
	}
	switch {
	case get("X-Zcode-Query-Source") != "" || get("X-Zcode-Session-Type") != "" || get("X-Zcode-Agent") != "":
		c.Name, c.SessionID = "zcode", get("X-Session-Id")
		c.AgentID = get("X-Zcode-Agent-Id")
		source := strings.ToLower(get("X-Zcode-Query-Source"))
		switch {
		case strings.Contains(source, "compact"):
			c.Purpose = "compaction"
		case c.AgentID != "" || strings.Contains(source, "subagent") || get("X-Zcode-Session-Type") == "subagent":
			c.Purpose = "subagent"
		case source != "" && source != "main_turn" && source != "main":
			c.Purpose = "auxiliary"
		}
	case get("X-Claude-Code-Session-Id") != "" || get("X-Claude-Code-Request-Class") != "":
		c.Name, c.SessionID, c.AgentID = "claude-code", get("X-Claude-Code-Session-Id"), get("X-Claude-Code-Agent-Id")
		switch purpose := get("X-Claude-Code-Request-Class"); purpose {
		case "subagent", "workflow", "compaction", "auxiliary":
			c.Purpose = purpose
		default:
			if c.AgentID != "" {
				c.Purpose = "subagent"
			}
		}
	case get("X-OpenCode-Session-Id") != "":
		c.Name, c.SessionID = "opencode", get("X-OpenCode-Session-Id")
	}
	metaID, _ := req.Metadata["conversation_id"].(string)
	c.SessionID = cmp.Or(get("X-Sandclave-Conversation"), strings.TrimSpace(metaID), c.SessionID)
	req.Client = c
	// Maintenance must not mutate a coding conversation. Without an agent ID
	// there's no safe way to correlate parallel subagents with their results.
	if c.Purpose == "main" || (c.Purpose == "subagent" || c.Purpose == "workflow") && c.AgentID != "" {
		req.ConversationID = c.SessionID
	}
}
