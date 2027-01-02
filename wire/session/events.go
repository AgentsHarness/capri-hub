package session

// Events stay mutable until publication so the sender can stamp its session,
// runtime and sequence without serializing a second time.
func turnEvent(kind, sessionID, promptID string) Event {
	e := Event{"type": kind}
	if sessionID != "" {
		e["sessionId"] = sessionID
	}
	if promptID != "" {
		e["promptId"] = promptID
	}
	return e
}

func (p DoneEventPayload) Event() Event {
	e := turnEvent("done", p.SessionID, p.PromptID)
	if p.PromptText != "" {
		e["promptText"] = p.PromptText
	}
	if p.StopReason != "" {
		e["stopReason"] = p.StopReason
	}
	if p.Meta != nil {
		e["meta"] = p.Meta
	}
	return e
}

func (p CancelledEventPayload) Event() Event {
	e := turnEvent("cancelled", p.SessionID, p.PromptID)
	if p.CancelTrigger != "" {
		e["cancelTrigger"] = p.CancelTrigger
	}
	return e
}

func (p TurnCompletedEventPayload) Event() Event {
	e := turnEvent("turn_completed", p.SessionID, p.PromptID)
	if p.PromptText != "" {
		e["promptText"] = p.PromptText
	}
	if p.Update != nil {
		e["update"] = p.Update
	}
	if p.Meta != nil {
		e["meta"] = p.Meta
	}
	if p.StopReason != "" {
		e["stopReason"] = p.StopReason
	}
	if p.PredictionTurnID != "" {
		e["predictionTurnId"] = p.PredictionTurnID
	}
	if p.AgentResult != "" {
		e["agentResult"] = p.AgentResult
	}
	if p.MsgSeq != 0 {
		e["msgSeq"] = p.MsgSeq
	}
	if p.ElapsedMs != 0 {
		e["elapsedMs"] = p.ElapsedMs
	}
	if p.TurnStartedAt != 0 {
		e["turnStartedAt"] = p.TurnStartedAt
	}
	if p.EndMs != 0 {
		e["endMs"] = p.EndMs
	}
	return e
}

func ChunkEvent(text string) Event {
	return Event{"type": "chunk", "text": text}
}

func ThoughtEvent(text string) Event {
	return Event{"type": "thought", "text": text}
}

// Native tool details may include provider-specific fields. Preserve them in
// both the initial call and later deltas without copying the payload.
func ToolCallEvent(update map[string]any) Event {
	return Event{"type": "tool_call", "toolCall": update}
}

func ToolCallUpdateEvent(update map[string]any) Event {
	return Event{"type": "tool_call_update", "toolCallUpdate": update}
}

// A missing window carries only a delta. An explicit window with unknown
// occupancy must publish used:null to invalidate the previous reading.
func UsageEvent(window *ContextUsage) Event {
	e := Event{"type": "usage"}
	if window != nil {
		e["used"], e["size"] = window.Used, window.Size
	}
	return e
}
