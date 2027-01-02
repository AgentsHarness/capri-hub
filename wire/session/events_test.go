package session

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Compare the fast, mutable publication path with the JSON tags used by the
// TypeScript generator. This catches missing fields as well as renamed keys.
func TestPublishedEventPayloads(t *testing.T) {
	meta := map[string]any{"promptId": "p"}
	tool := map[string]any{"toolCallId": "t", "providerField": true}
	done := DoneEventPayload{SessionID: "s", PromptID: "p", PromptText: "run tests", StopReason: "end_turn", Meta: meta}
	cancel := CancelledEventPayload{SessionID: "s", PromptID: "p", CancelTrigger: "send_now"}
	completed := TurnCompletedEventPayload{
		SessionID: "s", PromptID: "p", PromptText: "run tests", PredictionTurnID: "prediction", MsgSeq: 4,
		Update: map[string]any{"prompt_id": "p"}, Meta: meta, StopReason: "error", AgentResult: "failed",
		ElapsedMs: 12, TurnStartedAt: 11, EndMs: 23,
	}
	request := PendingReq{SessionID: "s", RequestID: "r", InteractionKind: "permission", PermissionMeta: true,
		Method: "session/request_permission", ReceivedAt: 10, DeadlineAt: 20, Params: tool}
	window := ContextUsage{Used: new(int64(0)), Size: 100}
	for _, tc := range []struct {
		kind    string
		event   Event
		payload any
	}{
		{"chunk", ChunkEvent("text"), ChunkEventPayload{Text: "text"}},
		{"thought", ThoughtEvent("idea"), ThoughtEventPayload{Text: "idea"}},
		{"tool_call", ToolCallEvent(tool), ToolCallEventPayload{ToolCall: tool}},
		{"tool_call_update", ToolCallUpdateEvent(tool), ToolCallUpdateEventPayload{ToolCallUpdate: tool}},
		{"usage", UsageEvent(&window), UsageEventPayload{Used: window.Used, Size: window.Size}},
		{"client_request", request.Event(), request},
		{"done", done.Event(), done},
		{"cancelled", cancel.Event(), cancel},
		{"turn_completed", completed.Event(), completed},
		{"turn_completed", TurnCompletedEventPayload{}.Event(), TurnCompletedEventPayload{}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			decode := func(value any) Event {
				t.Helper()
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				var out Event
				if err := json.Unmarshal(data, &out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			want := decode(tc.payload)
			want["type"] = tc.kind
			if got := decode(tc.event); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestUsageDeltaAndUnknownWindow(t *testing.T) {
	if _, found := UsageEvent(nil)["used"]; found {
		t.Fatal("delta would clear the context window")
	}
	data, err := json.Marshal(UsageEvent(&ContextUsage{Size: 100}))
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(data, &fields) != nil || string(fields["used"]) != "null" {
		t.Fatalf("unknown occupancy must invalidate the old count: %s, %v", data, err)
	}
}
