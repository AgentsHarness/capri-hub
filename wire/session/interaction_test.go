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
