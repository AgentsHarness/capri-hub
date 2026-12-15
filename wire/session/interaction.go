package session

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

// ValidEnvelope permits the old untyped shape, but a typed response always
// requires the original session and timestamp, even for a cancellation.
func (r ClientResponse) ValidEnvelope() bool {
	return r.RequestID != "" && (r.Result != nil) != (r.Error != "") &&
		(r.InteractionKind == "" || r.SessionID != "" && r.ReceivedAt > 0)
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
