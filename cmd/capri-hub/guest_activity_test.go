package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/AgentsHarness/capri-hub/internal/hub"
	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

func TestGuestActivityPinnedAndProjected(t *testing.T) {
	f := newGuestFixture(t)
	f.host1.respond(capri.ActivityPath, json.RawMessage(`{"ok":true,"result":{"sessionId":"s1","runtimeId":"custom","tasks":{"state":"ok","complete":true,"items":[{"taskId":"a","sessionId":"s1","running":true,"output":"secret"},{"sessionId":"other","taskId":"secret"}]},"probe":{"state":"ok","complete":true,"items":[{"taskId":"p","pid":3456,"command":"secret"}]},"subagents":{"state":"ok","complete":true,"items":[{"parentSessionId":"s1","subagentId":"action","childSessionId":"child","agentAddress":"secret"},{"parentSessionId":"other","subagentId":"bad","childSessionId":"secret"}]}}}`))
	post := func(path string, body map[string]any, want int) string {
		t.Helper()
		res, data := f.do(t, f.guest.Token, http.MethodPost, path+"?host=h1", body)
		if res.StatusCode != want {
			t.Fatalf("%s %d %v", path, res.StatusCode, data)
		}
		encoded, _ := json.Marshal(data)
		return string(encoded)
	}
	got := post(capri.ActivityPath, map[string]any{"sessionId": "s1", "SessionID": "other", "cwd": "/wrong", "CWD": "/other", "taskId": "extra"}, 200)
	if strings.Contains(got, "secret") || strings.Contains(got, "3456") || !strings.Contains(got, `"taskId":"a"`) || !strings.Contains(got, `"taskId":"p"`) {
		t.Fatal(got)
	}
	f.host1.mu.Lock()
	seen := f.host1.seen[0].Body
	f.host1.mu.Unlock()
	if len(seen) != 2 || seen["sessionId"] != "s1" || seen["cwd"] != "/w1" {
		t.Fatal(seen)
	}
	for _, id := range []string{"action", "bad", "secret"} {
		if f.h.GuestParentOf("h1", id) != "" {
			t.Fatal(id)
		}
	}
	if f.h.GuestParentOf("h1", "child") != "s1" {
		t.Fatal("child unreadable")
	}
	post(capri.UpdatesPath, map[string]any{"sessionId": "child", "parentSessionId": "s1"}, 200)
	post(capri.UpdatesPath, map[string]any{"sessionId": "child", "parentSessionId": "other"}, 403)
	for _, sid := range []string{"other", "child"} {
		for _, path := range []string{capri.ActivityPath, "/api/subagent/list-running", "/api/task-list", "/api/session-running-tasks", "/api/task-output"} {
			post(path, map[string]any{"sessionId": sid, "taskId": "a"}, 403)
		}
	}
	for _, path := range []string{"task-kill", "terminal/background", "subagent-cancel", "subagent/message", "subagent/get"} {
		post("/api/"+path, map[string]any{"sessionId": "s1"}, 403)
	}
	f.host1.respond("/api/task-output", json.RawMessage(`{"ok":true,"task":{"taskId":"a","output":"allowed","pid":3456,"outputFile":"secret"}}`))
	got = post("/api/task-output", map[string]any{"sessionId": "s1", "taskId": "a"}, 200)
	if !strings.Contains(got, "allowed") || strings.Contains(got, "secret") || strings.Contains(got, "3456") {
		t.Fatal(got)
	}
	post("/api/task-output", map[string]any{"sessionId": "s1", "taskId": "different"}, 502)
}

func TestGuestChildAfterRestartAndScopedCatalog(t *testing.T) {
	for _, path := range []string{capri.UpdatesPath, capri.ActivityPath} {
		t.Run(path, func(t *testing.T) {
			f := newGuestFixture(t)
			body := `{"ok":true,"sessionId":"s1","updates":[{"params":{"sessionId":"s1","update":{"sessionUpdate":"subagent_spawned","agentAddress":"secret","subagentId":"action","childSessionId":"child"}}}]}`
			if path != capri.UpdatesPath {
				body = `{"ok":true,"result":{"sessionId":"s1","subagents":{"state":"ok","items":[{"parentSessionId":"s1","subagentId":"action","childSessionId":"child","agentAddress":"secret"}]}}}`
			}
			f.host1.respond(path, json.RawMessage(body))
			res, data := f.do(t, f.guest.Token, http.MethodPost, path+"?host=h1", map[string]any{"sessionId": "s1"})
			raw, _ := json.Marshal(data)
			if res.StatusCode != 200 || f.h.GuestParentOf("h1", "child") != "s1" || f.h.GuestParentOf("h1", "action") != "" || strings.Contains(string(raw), "secret") {
				t.Fatal(string(raw))
			}
		})
	}
	var raw capri.HostSnapshot
	if err := json.Unmarshal([]byte(`{"runtimes":[{"id":"worker","available":true,"capabilityVersion":12,"capabilities":{"taskList":true,"taskKill":true}},{"id":"private"}]}`), &raw); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"worker", ""} {
		out := guestActivityCatalog(raw.Runtimes, id)
		data, _ := json.Marshal(out)
		if strings.Contains(string(data), "private") || strings.Contains(string(data), "taskKill") || strings.Contains(string(data), "taskList") != (id != "") {
			t.Fatal(string(data))
		}
	}
}

func TestGuestActivityPreservesReadTraits(t *testing.T) {
	info := capri.RuntimeInfo{ID: "worker", Available: true, CapabilityVersion: capri.CapabilityVersion,
		Capabilities: map[string]bool{
			capri.TaskList: true, capri.TaskOutput: true, capri.SubagentList: true, capri.SessionPlan: true,
			capri.LiveTaskCensus: true, capri.TaskOutputLiveOnly: true, capri.SubagentReuse: true,
			capri.SubagentCancel: true, capri.SubagentMessage: true, capri.TaskKill: true,
		}}
	out := guestActivityCatalog([]capri.RuntimeInfo{info}, info.ID)
	if len(out) != 1 || len(out[0].Capabilities) != 7 {
		t.Fatal(out)
	}
	for _, key := range []string{capri.TaskList, capri.TaskOutput, capri.SubagentList, capri.SessionPlan,
		capri.LiveTaskCensus, capri.TaskOutputLiveOnly, capri.SubagentReuse} {
		if !out[0].Capabilities[key] {
			t.Errorf("guest lost %s", key)
		}
	}
}

func TestGuestIgnoresPrivateAndUnknownExtensions(t *testing.T) {
	var raw capri.HostSnapshot
	if err := json.Unmarshal([]byte(`{"runtimes":[{"id":"sample","available":true,"capabilityVersion":12,"capabilities":{"taskList":true,"grokExtensions":true,"grok.memory":true,"host.goal.manage":true,"future.action":true}}]}`), &raw); err != nil {
		t.Fatal(err)
	}
	out := guestActivityCatalog(raw.Runtimes, "sample")
	encoded, _ := json.Marshal(out)
	if !strings.Contains(string(encoded), `"taskList":true`) || strings.Contains(string(encoded), "grok") || strings.Contains(string(encoded), "goal") || strings.Contains(string(encoded), "future") {
		t.Fatal(string(encoded))
	}
}

func TestGuestActivitySourceAuthority(t *testing.T) {
	h := hub.NewWithDir(t.TempDir())
	read := func(snapshot capri.Activity) capri.Activity {
		t.Helper()
		body, err := json.Marshal(map[string]any{"ok": true, "result": snapshot})
		if err != nil {
			t.Fatal(err)
		}
		out, err := guestActivity(h, "h1", "s1", body)
		var response struct{ Result capri.Activity }
		if err != nil || json.Unmarshal(out, &response) != nil || strings.Contains(string(out), "secret") {
			t.Fatal(string(out), err)
		}
		return response.Result
	}
	probe := []capri.ActivityProcess{{TaskID: "task", PID: 42, Command: "secret"}}
	snapshot := capri.Activity{SessionID: "s1", RuntimeID: "worker", Detached: &probe,
		Tasks:     capri.ActivitySource[capri.ActivityTask]{State: capri.ActivityFailed, Reason: "secret", Complete: true, Items: []capri.ActivityTask{{SessionID: "s1", TaskID: "secret"}}},
		Probe:     capri.ActivitySource[capri.ActivityProcess]{State: capri.ActivityOK, Complete: true, Items: probe},
		Subagents: capri.ActivitySource[capri.ActivitySubagent]{State: capri.ActivityUnsupported, Complete: true, Items: []capri.ActivitySubagent{{ParentSessionID: "s1", SubagentID: "secret", ChildSessionID: "child"}}},
	}
	if got := read(snapshot); got.Tasks.Complete || got.Tasks.Reason != "unavailable" || got.Detached != nil || got.Subagents.Complete || h.GuestParentOf("h1", "child") != "" {
		t.Fatal(got)
	}
	snapshot.Tasks = capri.ActivitySource[capri.ActivityTask]{State: capri.ActivityOK, Complete: true}
	if got := read(snapshot); got.Tasks.Complete || got.Detached != nil {
		t.Fatalf("missing items treated as a complete empty page: %+v", got)
	}
	snapshot.Tasks.Items = []capri.ActivityTask{}
	if got := read(snapshot); got.Detached == nil || len(*got.Detached) != 1 || (*got.Detached)[0] != (capri.ActivityProcess{TaskID: "task"}) {
		t.Fatal(got)
	}
	snapshot.Tasks.Items = []capri.ActivityTask{{TaskID: "task", SessionID: "s1"}}
	if got := read(snapshot); got.Detached != nil {
		t.Fatal("owned task cannot be detached", got)
	}
	snapshot.Detached = &[]capri.ActivityProcess{}
	if got := read(snapshot); got.Detached == nil || len(*got.Detached) != 0 {
		t.Fatal("empty hint lost", got)
	}
}

func TestGuestTaskLogRejectsMismatchedOwnershipAndTypes(t *testing.T) {
	request := []byte(`{"sessionId":"s1","taskId":"a"}`)
	for _, body := range []string{
		`{"ok":true,"sessionId":"other","task":{"taskId":"a"}}`,
		`{"ok":true,"task":{"taskId":"a","sessionId":"other"}}`,
		`{"ok":true,"task":{"taskId":"a","owner_session_id":"other"}}`,
		`{"ok":true,"task":{"taskId":"a","output":{"secret":true}}}`,
		`{"ok":true,"task":{"taskId":"a","running":true,"completed":true}}`,
	} {
		if _, err := guestTaskOutput("s1", request, []byte(body)); err == nil {
			t.Fatal(body)
		}
	}
}
