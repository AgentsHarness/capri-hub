package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestGuestInteractionStatusAndHistory(t *testing.T) {
	f := newGuestFixture(t)
	request := map[string]any{"sessionId": "s1", "requestId": "private-id", "interactionKind": "editor", "method": "session/request_permission", "receivedAt": 23, "params": map[string]any{"prefill": "private-text"}}
	status := map[string]any{"hostId": "h1", "sessionId": "another", "pendingRequests": []any{request, request,
		map[string]any{"sessionId": "s1", "receivedAt": 5, "deadlineAt": 8},
		map[string]any{"sessionId": "s1", "interactionKind": "private-new-kind", "receivedAt": 25},
		map[string]any{"sessionId": "another", "receivedAt": 1}},
		"runtimes": []any{map[string]any{"capabilityVersion": 7, "capabilities": map[string]bool{"clientResponse": true, "permissions": false}}}}
	f.host1.respond("/api/status", status)
	_, got := f.do(t, f.guest.Token, http.MethodGet, "/api/status?host=h1&session=s1", nil)
	pending := got["pendingInput"].(map[string]any)
	if pending["kind"] != "editor" || pending["receivedAt"] != 23.0 || pending["count"] != 2.0 || got["pendingRequests"] != nil || got["sessionId"] != "s1" || got["runtimes"] != nil {
		t.Fatal(got)
	}
	_, owner := f.do(t, f.admin, http.MethodGet, "/api/status?host=h1", nil)
	if owner["pendingRequests"] == nil || owner["runtimes"].([]any)[0].(map[string]any)["capabilities"].(map[string]any)["clientResponse"] != true {
		t.Fatal(owner)
	}
	for _, path := range []string{"client-response", "permission-response", "events", "session-overview", "prompt/status"} {
		method := http.MethodPost
		if path == "events" || path == "session-overview" {
			method = http.MethodGet
		}
		res, _ := f.do(t, f.guest.Token, method, "/api/"+path+"?host=h1", nil)
		if res.StatusCode != 403 {
			t.Fatal(path, res.StatusCode)
		}
	}
	for _, detail := range []string{"lite", "full"} {
		updates := []any{}
		for i, update := range []map[string]any{
			{"sessionUpdate": "tool_call", "title": "private-title", "_meta": map[string]any{"x.ai/tool": map[string]any{"kind": "ask_user"}, "lite": map[string]any{"msgSeqEnd": 3}}},
			{"sessionUpdate": "tool_call_update", "rawInput": map[string]any{"variant": "AskUserQuestion"}, "title": "private-question"},
			{"sessionUpdate": "tool_call_update", "rawOutput": map[string]any{"type": "AskUserQuestion"}, "content": "private-answer"},
			{"sessionUpdate": "pending_interaction", "text": "private-question"},
			{"sessionUpdate": "interaction_resolved", "text": "private-answer"},
			{"sessionUpdate": "tool_call", "title": "public-list"},
		} {
			updates = append(updates, map[string]any{"msgSeq": i + 1, "params": map[string]any{"update": update}})
		}
		f.host1.respond("/api/session-updates", map[string]any{"ok": true, "sessionId": "s1", "updates": updates, "totalCount": 6, "pendingRequests": []any{request}})
		res, page := f.do(t, f.guest.Token, http.MethodPost, "/api/session-updates?host=h1", map[string]any{"sessionId": "s1", "detail": detail, "stream": true})
		data, _ := json.Marshal(page)
		if res.StatusCode != 200 || bytes.Contains(data, []byte("private")) || !bytes.Contains(data, []byte("public-list")) || !bytes.Contains(data, []byte("msgSeqEnd")) || len(page["updates"].([]any)) != 6 || page["updates"].([]any)[2].(map[string]any)["msgSeq"] != 3.0 {
			t.Fatal(string(data))
		}
	}
}

func TestGuestHistoryRequiresExactOwner(t *testing.T) {
	f := newGuestFixture(t)
	for _, page := range []map[string]any{{}, {"sessionId": ""}, {"sessionId": "s2"}, {"sessionId": 1}} {
		page["updates"] = []any{map[string]any{"text": "private"}}
		f.host1.respond("/api/session-updates", page)
		res, body := f.do(t, f.guest.Token, http.MethodPost, "/api/session-updates?host=h1", map[string]any{"sessionId": "s1"})
		if res.StatusCode != http.StatusBadGateway || body["updates"] != nil {
			t.Fatalf("unexpected response %d: %v", res.StatusCode, body)
		}
	}
}

func TestGuestInteractionWSReconnect(t *testing.T) {
	f := newGuestFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for i, kind := range []string{"client_request", "client_request_resolved"} {
		conn, _, err := websocket.Dial(ctx, f.guestWSURL(t, "h1"), nil)
		if err != nil {
			t.Fatal(err)
		}
		frames := feFrames(ctx, conn)
		if waitForFrameType(frames, "hello", 3*time.Second) == nil {
			t.Fatal("guest handshake")
		}
		for j, event := range []map[string]any{
			{"type": "tool_call", "toolCall": map[string]any{"rawInput": map[string]any{"questions": []string{"private"}}}},
			{"type": "tool_call_update", "toolCallUpdate": map[string]any{"rawOutput": map[string]any{"type": "AskUserQuestion"}, "content": "private"}},
			{"type": "session_notification", "params": map[string]any{"update": map[string]any{"sessionUpdate": "pending_interaction", "text": "private"}}},
			{"type": "tool_call", "toolCall": map[string]any{"title": "public"}},
			{"type": kind, "requestId": "private", "params": map[string]any{"text": "private"}, "result": "private"},
		} {
			event["sessionId"] = "s1"
			pushHostEvent(t, ctx, f.host1.conn, 5*i+j+1, event)
		}
		seenTool := false
	read:
		for {
			select {
			case frame, ok := <-frames:
				data, _ := json.Marshal(frame)
				if !ok || bytes.Contains(data, []byte("private")) {
					t.Fatal(string(data))
				}
				if bytes.Contains(data, []byte("public")) {
					seenTool = true
				}
				events, _ := frame["events"].([]any)
				for _, raw := range events {
					event := raw.(map[string]any)
					if event["type"] != kind {
						continue
					}
					if !seenTool || event["sessionId"] != "s1" || event["requestId"] != nil || event["params"] != nil {
						t.Fatal(event)
					}
					break read
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		conn.Close(websocket.StatusNormalClosure, "")
	}
}

func TestGuestStatusRejectsForeignDeviceAndFiltersPending(t *testing.T) {
	f := newGuestFixture(t)
	for _, id := range []string{"", "h2"} {
		f.host1.respond("/api/status", map[string]any{"hostId": id, "sessionId": "s1", "models": "secret"})
		res, got := f.do(t, f.guest.Token, http.MethodGet, "/api/status?host=h1&session=s1", nil)
		if res.StatusCode != 502 || got["models"] != nil {
			t.Fatal(res.StatusCode, got)
		}
	}
	f.host1.respond("/api/status", json.RawMessage(`{"hostId":"h1","sessionId":"s1",
 "agentDisplay":{"version":"private"},"sessionMeta":{"private":true},
 "pendingRequests":[
  {"sessionId":"s1","requestId":"old","interactionKind":"plan","deadlineAt":5},
  {"sessionId":"s1","requestId":"a","receivedAt":12,"method":"session/request_permission","interactionKind":"private"},
  {"sessionId":"s1","requestId":"a","receivedAt":12,"interactionKind":"input"},
  {"sessionId":"s1","requestId":"b","receivedAt":13,"interactionKind":"select"}] }`))
	res, got := f.do(t, f.guest.Token, http.MethodGet, "/api/status?host=h1&session=s1", nil)
	p, _ := got["pendingInput"].(map[string]any)
	if res.StatusCode != 200 || got["sessionState"] != "awaiting" || p["kind"] != "other" || p["count"] != 2.0 || p["receivedAt"] != 12.0 || len(p) != 3 || got["agentDisplay"] != nil || got["sessionMeta"] != nil {
		t.Fatal(res.StatusCode, got)
	}
}
