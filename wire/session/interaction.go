package session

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
