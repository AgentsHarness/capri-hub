package hub

import (
	"cmp"
	"encoding/json"
	"log"
)

// /api/prompt acknowledges admission. The actual turn can fail later,
// including when there are no connected browsers.
func (s *session) logEventFailure(info HostInfo, ev Event, raw json.RawMessage) {
	kind := ev["type"].(string)
	var detail struct {
		logTarget
		logProblem
		Source     string `json:"source"`
		StopReason string `json:"stopReason"`
		Update     struct {
			Error       json.RawMessage `json:"error"`
			StopReason  string          `json:"stop_reason"`
			PromptID    string          `json:"prompt_id"`
			AgentResult string          `json:"agent_result"`
		} `json:"update"`
		Params struct {
			StopReason string `json:"stopReason"`
		} `json:"params"`
	}
	var fields logFields
	if len(raw) <= diagnosticBodyLimit {
		_ = json.Unmarshal(raw, &detail)
	} else {
		fields.add("inspection", "size_limit")
	}
	detail.SessionID = eventSessionID(ev)
	switch kind {
	case "turn_completed", "done", "prompt_complete":
		reason := cmp.Or(detail.StopReason, detail.Update.StopReason, detail.Params.StopReason)
		if reason != "error" && reason != "rate_limit" && reason != "failed" {
			return
		}
		fields.add("reason", reason)
		detail.PromptID = cmp.Or(detail.PromptID, detail.Update.PromptID)
		detail.Message = cmp.Or(detail.Message, detail.Update.AgentResult)
	case "auto_compact_failed":
		if len(detail.Update.Error) != 0 {
			detail.Error = detail.Update.Error
		}
	case "tool_call_update":
		// Only the failure status is diagnostic. The output may contain files.
		fields.add("reason", "failed")
	}
	fields.add("host_name", diagnosticText(info.HostName))
	fields.add("host_version", diagnosticText(info.Version))
	fields.target(detail.logTarget)
	if kind != "tool_call_update" {
		fields.add("source", diagnosticText(detail.Source))
		detail.logProblem.describe(&fields)
	}
	log.Printf("[host-event] boot=%d host=%s epoch=%d seq=%d type=%s outcome=event_error%s",
		s.h.hubBoot, logValue(s.hostID), s.epoch, evSeq(ev), kind, fields.String())
}
