package hub

import (
	"encoding/json"
	"errors"
	"strings"

	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

// GuestInteractionKind is a closed vocabulary. Never copy arbitrary methods
// or provider-supplied kind strings into a guest-visible summary.
func GuestInteractionKind(req map[string]any) string {
	params, _ := req["params"].(map[string]any)
	kind, _ := req["interactionKind"].(string)
	if kind == "" {
		kind, _ = params["interactionKind"].(string)
	}
	switch kind {
	case "permission", "select", "question", "questions", "input", "editor", "plan", "folder_trust", "diff_review", "mcp_elicit":
		return kind
	case "":
		method, _ := req["method"].(string)
		switch strings.TrimPrefix(method, "_") {
		case "session/request_permission":
			return "permission"
		case "x.ai/ask_user_question":
			return "question"
		case "x.ai/exit_plan_mode":
			return "plan"
		case "x.ai/folder_trust/request":
			return "folder_trust"
		case "x.ai/diff_review":
			return "diff_review"
		case "x.ai/mcp/elicit":
			return "mcp_elicit"
		}
	}
	return "other"
}

func interactionEnvelope(row map[string]any) bool {
	if row == nil {
		return false
	}
	if capri.InteractionTool(row) || GuestInteractionKind(row) != "other" {
		return true
	}
	for _, field := range []string{"type", "sessionUpdate", "method"} {
		switch row[field] {
		case "client_request", "client_request_resolved", "pending_interaction", "interaction_resolved", "diff_review", "permission_request", "permission_response":
			return true
		}
	}
	for _, field := range []string{"params", "update", "fullUpdate", "toolCall", "toolCallUpdate"} {
		if nested, ok := row[field].(map[string]any); ok && interactionEnvelope(nested) {
			return true
		}
	}
	return false
}

// Preserve page coordinates even for lite projection and offset-based reads.
// An interaction is a live control message, never a replayable guest card.
func GuestHistory(body []byte, target string) ([]byte, error) {
	var page map[string]json.RawMessage
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, err
	}
	if raw := page["sessionId"]; raw != nil {
		var id string
		if json.Unmarshal(raw, &id) != nil || id != "" && id != target {
			return nil, errors.New("history target mismatch")
		}
	}
	delete(page, "pendingRequests")
	delete(page, "pendingInput")
	if raw := page["updates"]; raw != nil {
		var updates []json.RawMessage
		if err := json.Unmarshal(raw, &updates); err != nil {
			return nil, err
		}
		for i, row := range updates {
			var fields map[string]any
			if err := json.Unmarshal(row, &fields); err != nil {
				return nil, err
			}
			params, _ := fields["params"].(map[string]any)
			update, _ := params["update"].(map[string]any)
			if sid, _ := params["sessionId"].(string); sid != "" && sid != target {
				return nil, errors.New("history envelope target mismatch")
			}
			if tag, _ := update["sessionUpdate"].(string); strings.HasPrefix(tag, "subagent_") {
				delete(update, "agentAddress")
				delete(update, "agent_address")
				updates[i], _ = json.Marshal(fields)
			}
			if interactionEnvelope(fields) {
				stub := map[string]any{}
				if seq, ok := fields["msgSeq"].(float64); ok {
					stub["msgSeq"] = seq
				}
				params, _ := fields["params"].(map[string]any)
				update, _ := params["update"].(map[string]any)
				meta, _ := update["_meta"].(map[string]any)
				lite, _ := meta["lite"].(map[string]any)
				if end, ok := lite["msgSeqEnd"].(float64); ok {
					stub["params"] = map[string]any{"update": map[string]any{"_meta": map[string]any{"lite": map[string]any{"msgSeqEnd": end}}}}
				}
				updates[i], _ = json.Marshal(stub)
			}
		}
		page["updates"], _ = json.Marshal(updates)
	}
	return json.Marshal(page)
}

// Build a fresh map even on the pre-encoded path. Keeping rawWireKey would
// cause MarshalEvent to bypass the projection entirely. The guest refreshes
// its scoped status on this edge and never needs a request ID or answer.
func guestProjection(ev Event) Event {
	switch ev["type"] {
	case "subagent_spawned", "subagent_progress", "subagent_finished":
		data, err := MarshalEvent(ev)
		var row Event
		if err != nil || json.Unmarshal(data, &row) != nil {
			return nil
		}
		update, _ := row["update"].(map[string]any)
		for _, obj := range []map[string]any{row, update} {
			delete(obj, "agentAddress")
			delete(obj, "agent_address")
		}
		return row
	case "client_request", "client_request_resolved", "pending_interaction", "interaction_resolved", "diff_review":
		return Event{"type": ev["type"], "hostId": ev["hostId"], "sessionId": eventSessionID(ev), "seq": ev["seq"]}
	case "session_notification", "ext_notification", "xai_notification", "tool_call", "tool_call_update", "tool_call_delta_chunk":
		row := map[string]any(ev)
		if raw, ok := ev[rawWireKey].(json.RawMessage); ok {
			row = nil
			if json.Unmarshal(raw, &row) != nil {
				return nil
			}
		}
		if interactionEnvelope(row) {
			return nil
		}
	}
	return ev
}
