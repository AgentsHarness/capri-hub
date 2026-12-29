package session

import "strings"

// PermissionResult is the client-response result for a permission card.
// The selected ID belongs to the card, including for a rejection. A cancelled
// reply may carry a follow-up when the provider offers a reject-once option.
type PermissionResult struct {
	Outcome         string           `json:"outcome"` // accepted or cancelled
	OptionID        string           `json:"optionId,omitempty"`
	Scope           *PermissionScope `json:"scope,omitempty"`
	FollowupMessage string           `json:"followupMessage,omitempty"`
}

// PermissionScope keeps the field names used by the existing permission card.
type PermissionScope struct {
	Kind         string   `json:"kind,omitempty"`
	ToolName     string   `json:"tool_name,omitempty"`
	Server       string   `json:"server,omitempty"`
	CommandParts []string `json:"commandParts,omitempty"`
	IsGlob       bool     `json:"isGlob,omitempty"`
}

// ValidEnvelope binds every reply, including cancellation, to one live card.
func (r ClientResponse) ValidEnvelope() bool {
	return r.SessionID != "" && r.RequestID != "" && r.ReceivedAt > 0 && r.InteractionKind != "" &&
		(r.Result != nil) != (r.Error != "")
}

// InteractionTool recognizes private interaction payloads even when a page
// contains only the final update, or a lite fold has removed the input.
// Older ACP producers used tool metadata and tagged input/output variants.
func InteractionTool(tool map[string]any) bool {
	if tool["interactionKind"] != nil || tool["privateInteraction"] == true {
		return true
	}
	for _, key := range []string{"kind", "name", "title", "variant", "type"} {
		switch tool[key] {
		case "ask_user", "ask_user_question", "AskUserQuestion", "request_user_input", "requestUserInput", "mcp_elicit", "McpElicit":
			return true
		}
	}
	if tool["questions"] != nil || tool["UserAnswered"] != nil {
		return true
	}
	for _, key := range []string{"rawInput", "rawOutput", "raw_input", "raw_output", "_meta", "meta", "x.ai/tool", "updateParams"} {
		if nested, ok := tool[key].(map[string]any); ok && InteractionTool(nested) {
			return true
		}
	}
	return false
}

// IsInteractionEnvelope reports whether a live event or stored history row
// carries a private interaction payload that must be withheld from guests.
// Legacy carrier recognition lives in the shared contract rather than in the
// Hub relay so transport code stays provider-agnostic.
func IsInteractionEnvelope(row map[string]any) bool {
	if row == nil {
		return false
	}
	if InteractionTool(row) || legacyInteractionMethod(row) {
		return true
	}
	for _, field := range []string{"type", "sessionUpdate", "method"} {
		switch row[field] {
		case "client_request", "client_request_resolved", "pending_interaction", "interaction_resolved", "diff_review", "permission_request", "permission_response":
			return true
		}
	}
	for _, field := range []string{"params", "update", "toolCall", "toolCallUpdate"} {
		if nested, ok := row[field].(map[string]any); ok && IsInteractionEnvelope(nested) {
			return true
		}
	}
	return false
}

func legacyInteractionMethod(req map[string]any) bool {
	params, _ := req["params"].(map[string]any)
	kind, _ := req["interactionKind"].(string)
	if kind == "" {
		kind, _ = params["interactionKind"].(string)
	}
	if (PendingReq{InteractionKind: kind}).GuestKind() != GuestOther {
		return true
	}
	method, _ := req["method"].(string)
	switch strings.TrimPrefix(method, "_") {
	case "session/request_permission", "x.ai/ask_user_question", "x.ai/exit_plan_mode",
		"x.ai/folder_trust/request", "x.ai/diff_review", "x.ai/mcp/elicit":
		return true
	}
	return false
}
