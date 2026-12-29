package session

import (
	"encoding/json"
	"testing"
)

func TestClientResponseIdentityAndPayload(t *testing.T) {
	for _, test := range []struct {
		input string
		valid bool
	}{
		{`{"requestId":"r","error":"unscoped"}`, false},
		{`{"requestId":"r","sessionId":"s","receivedAt":12,"error":"missing kind"}`, false},
		{`{"requestId":"r","sessionId":"s","receivedAt":12,"interactionKind":"select","result":{"outcome":"accepted","optionId":"yes"}}`, true},
		{`{"requestId":"r","sessionId":"s","receivedAt":12,"interactionKind":"permission","result":{"outcome":"cancelled"}}`, true},
		{`{"requestId":"r","sessionId":"s","receivedAt":12,"interactionKind":"input","error":"unsupported"}`, true},
		{`{"requestId":"r","receivedAt":12,"interactionKind":"permission","error":"missing session"}`, false},
		{`{"requestId":"r","sessionId":"s","interactionKind":"permission","result":{"outcome":"cancelled"}}`, false},
		{`{"sessionId":"s","receivedAt":12,"interactionKind":"permission","result":{}}`, false},
		{`{"requestId":"r","sessionId":"s","receivedAt":12,"interactionKind":"input","result":{},"error":"ambiguous"}`, false},
		{`{"requestId":"r"}`, false},
	} {
		var body ClientResponse
		if err := json.Unmarshal([]byte(test.input), &body); err != nil || body.ValidEnvelope() != test.valid {
			t.Errorf("%s: got %+v, %v", test.input, body, err)
		}
	}
}

func TestIsInteractionEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  map[string]any
		want bool
	}{
		{"nil", nil, false},
		{"plain chunk", map[string]any{"type": "chunk", "text": "hi"}, false},
		{"private marker", map[string]any{"params": map[string]any{"update": map[string]any{"privateInteraction": true}}}, true},
		{"client_request", map[string]any{"type": "client_request", "requestId": "r1"}, true},
		{"legacy permission method", map[string]any{"method": "_session/request_permission"}, true},
		{"legacy question method", map[string]any{"params": map[string]any{"method": "x.ai/ask_user_question"}}, true},
		{"nested tool call", map[string]any{"toolCall": map[string]any{"name": "ask_user_question"}}, true},
	} {
		if got := IsInteractionEnvelope(tc.row); got != tc.want {
			t.Errorf("%s: IsInteractionEnvelope = %v, want %v", tc.name, got, tc.want)
		}
	}
}
