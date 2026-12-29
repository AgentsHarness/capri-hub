package hub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/AgentsHarness/capri-hub/wire"
)

func captureDiagnostics(t *testing.T) func() string {
	t.Helper()
	prev := log.Writer()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return func() string {
		// Detach before reading: the session reader can still be logging.
		log.SetOutput(prev)
		return buf.String()
	}
}

func TestRelayDiagnosticsAgentRejection(t *testing.T) {
	h := NewWithDir("")
	testPair(t, h, "windows-pc", "Test PC")
	host := dialFakeHost(t, h, "windows-pc", 12)
	version := "v1.0.9"
	h.UpdateHostStatus("windows-pc", HostStatusPatch{Version: &version})
	logs := captureDiagnostics(t)
	body := json.RawMessage(`{"runtimeId":"codex","cwd":"private-dir","runtimeModel":"astra","runtimeEffort":"xhigh","runtimeMode":{"permission":"read-only"},"meta":{"token":"private-key"}}`)
	result := make(chan RelayResponse, 1)
	go func() {
		resp, _ := h.DispatchOpts(t.Context(), "windows-pc", "POST", "/api/session?ticket=private-ticket", body, DispatchOptions{IdemKey: "private-idem:session", IdemScope: "root"})
		result <- resp
	}()
	req := host.recvType(wire.TypeRequest, 2*time.Second)
	raw := `{"ok":false,"code":-32602,"error":"unknown variant in config\nAuthorization: Bearer private-bearer","data":"private-detail"}`
	host.send(respondFrame(req.ReqID, 1, 200, []byte(raw[:30]), true))
	host.send(respondFrame(req.ReqID, 2, 200, []byte(raw[30:]), false))
	select {
	case got := <-result:
		if got.Status != 200 || string(got.Body) != raw {
			t.Fatalf("response changed: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no response")
	}
	output := logs()
	for _, want := range []string{fmt.Sprintf("req=%s boot=%d host=windows-pc end status=200", req.ReqID, h.hubBoot),
		"method=POST path=/api/session stage=response outcome=host_error epoch=12", `host_name="Test PC"`, "host_version=v1.0.9", "duration_ms=", "code=-32602", "unknown variant in config", "runtime=codex", "model=astra effort=xhigh permission=read-only"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in %s", want, output)
		}
	}
	if strings.Contains(output, "private-") || strings.Contains(output, "\nAuthorization") {
		t.Errorf("unsafe log: %s", output)
	}
}

func TestRelayDiagnosticsFailureKinds(t *testing.T) {
	for _, tc := range []struct {
		status                int
		body, outcome, detail string
	}{
		{409, `{"ok":false,"error":{"code":"session_in_use","message":"writer conflict","data":"private-detail"}}`, "host_error", `code=session_in_use error="writer conflict"`},
		{502, `{"message":"bad gateway"}`, "host_error", `error="bad gateway"`},
		{200, `{"ok":true,"result":{"success":false,"error":"extension failed"}}`, "host_error", `envelope=result error="extension failed"`},
		{200, `{"ok":true,"sessionId":"private-session","result":[{"error":"private-history"}]}`, "ok", "session_ref="},
		{200, `{"ok":true,"sessionId":" "}`, "invalid_response", "missing sessionId"},
		{200, `{"ok":true,"sessionId":"private-session","warning":"model rejected"}`, "warning", `warning="model rejected"`},
		{200, `{"ok":true}`, "invalid_response", "missing sessionId"},
		{200, `{"sessionId":"private-session","message":"private-text","result":{"log":"private-output"}}`, "ok", "session_ref="},
		{200, `{"ok":true,"message":"` + strings.Repeat("x", diagnosticBodyLimit) + `"}`, "http_ok", "inspection=size_limit"},
	} {
		logs := captureDiagnostics(t)
		trace := relayLog{path: "/api/session"}
		trace.end(42, "1", nil, RelayResponse{Status: tc.status, Body: json.RawMessage(tc.body)}, nil, time.Second)
		output := logs()
		if !strings.Contains(output, "outcome="+tc.outcome+" ") || !strings.Contains(output, tc.detail) || strings.Contains(output, "private-") || len(output) > 1024 {
			t.Errorf("want %s with %s, got %.500s", tc.outcome, tc.detail, output)
		}
	}
	h := NewWithDir("")
	testPair(t, h, "offline", "Laptop")
	logs := captureDiagnostics(t)
	_, err := h.Dispatch(t.Context(), "offline", "POST", "/api/session", nil)
	output := logs()
	if err == nil || !strings.Contains(output, "stage=lookup outcome=relay_error") || !strings.Contains(output, "code=not_delivered") || !strings.Contains(output, "status=503") {
		t.Errorf("missing offline diagnostics: %s", output)
	}
}

func TestDiagnosticsInterruptedWrite(t *testing.T) {
	h := NewWithDir("")
	testPair(t, h, "h1", "Device")
	logs := captureDiagnostics(t)
	host := dialFakeHost(t, h, "h1", 15)
	done := make(chan error, 1)
	go func() {
		_, err := h.Dispatch(t.Context(), "h1", "POST", "/api/session", json.RawMessage(`{"runtimeId":"codex"}`))
		done <- err
	}()
	host.recvType(wire.TypeRequest, 2*time.Second)
	// A new Host process cannot answer the old epoch's in-flight writes.
	dialFakeHost(t, h, "h1", 16)
	host.waitReason(2 * time.Second)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected interrupted write")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending write survived restart")
	}
	output := logs()
	for _, want := range []string{
		"transport=fake epoch=15 outcome=detached", "epoch=16 outcome=attached",
		"stage=wait outcome=relay_error epoch=15 code=unknown", "runtime=codex",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in %s", want, output)
		}
	}
}

func TestHostEventDiagnostics(t *testing.T) {
	h := NewWithDir("")
	testPair(t, h, "device", "Tablet")
	host := dialFakeHost(t, h, "device", 7)
	logs := captureDiagnostics(t)
	// A successful prompt receipt must be traceable to the later failure.
	trace := relayLog{path: "/api/prompt", host: "device"}
	trace.end(h.hubBoot, "2", []byte(`{"blocks":[{"text":"private-prompt"}],"sessionId":"private-session","meta":{"promptId":"private-id"}}`), RelayResponse{Status: 200, Body: json.RawMessage(`{"ok":true}`)}, nil, time.Second)
	failure := `{"seq":2,"type":"error","runtimeId":"codex","sessionId":"private-session","meta":{"promptId":"private-id"},"message":"Quota exceeded","code":"rate_limit","source":"agent"}`
	host.events(1, 0, chunkEvent(1, "private-delta"), failure)
	host.events(2, 0, failure,
		`{"seq":3,"type":"turn_completed","update":{"stop_reason":"rate_limit","agent_result":"retry later"}}`,
		`{"seq":4,"type":"tool_call_update","toolCallUpdate":{"status":"failed","output":"private-output"}}`,
		`{"seq":5,"type":"auto_compact_failed","update":{"error":"compaction failed"}}`,
		`{"seq":6,"type":"turn_completed","update":{"stop_reason":"end_turn","agent_result":"private-answer"}}`)
	for host.recvType(wire.TypeHeartbeat, 2*time.Second).Ack < 6 {
	}
	output := logs()
	if strings.Count(output, "outcome=event_error") != 4 || strings.Contains(output, "private-") {
		t.Fatalf("unexpected event logs: %s", output)
	}
	for _, want := range []string{"host=device epoch=7 seq=2 type=error", "runtime=codex", "source=agent", "code=rate_limit", "Quota exceeded", "retry later", "type=tool_call_update", "compaction failed"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in %s", want, output)
		}
	}
	for _, field := range []string{"session_ref=", "prompt_ref="} {
		_, tail, found := strings.Cut(output, field)
		if !found || strings.Count(output, field+strings.Fields(tail)[0]) != 2 {
			t.Errorf("missing correlation for %s in %s", field, output)
		}
	}
}

func TestDiagnosticsRedactAndBound(t *testing.T) {
	for _, value := range []string{`https://u:private-pass@host/file?q=private-query`, `Bearer private-token`, `"OPENAI_API_KEY": "private key"`, `Cookie: auth=private-sid; x=2`, `sk-private-key-001`, `C:\Users\private-user\file`, `/Users/private-user/.config`, `prompt: private text`} {
		got := diagnosticText("bad config: " + value)
		if !strings.HasPrefix(got, "bad config") || strings.Contains(got, "private") {
			t.Errorf("redaction failed: %q", got)
		}
	}
	var fields logFields
	fields.add("runtime", "codex\nforged=true")
	fields.detail("error", "失败\r\n"+strings.Repeat("详", 2000))
	if got := fields.String(); !utf8.ValidString(got) || len(got) > 900 || strings.ContainsAny(got, "\r\n") {
		t.Errorf("unsafe diagnostic: %.120s", got)
	}
}
