package session

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestSessionSnapshotAndHello(t *testing.T) {
	for _, test := range []struct {
		busy, awaiting bool
		phase          SessionPhase
	}{
		{false, false, SessionIdle}, {true, false, SessionActive}, {true, true, SessionAwaiting},
	} {
		row := SessionState{SessionID: "current", RuntimeID: "sample", Busy: test.busy, AwaitingInput: test.awaiting}.Snapshot()
		status := Status{HostSnapshot: HostSnapshot{ReadySnapshot: ReadySnapshot{SessionID: "current"}, Busy: true, BootError: "offline", Roster: []SessionSnapshot{
			SessionState{SessionID: "background", Busy: true}.Snapshot(), row,
		}}, AuthMeta: "private", SessionMeta: "private", Mode: "hub", HubURL: "private"}
		hello := status.Hello()
		if row.Phase != test.phase || hello.Busy != test.busy || !status.Busy {
			t.Fatalf("status %+v hello %+v", status, hello)
		}
		data, err := json.Marshal(hello)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		if out["type"] != "hello" || out["bootError"] != "offline" || out["roster"].([]any)[1].(map[string]any)["state"] != test.phase {
			t.Fatal(string(data))
		}
		for _, key := range []string{"authMeta", "sessionMeta", "mode", "hubUrl", "error"} {
			if _, found := out[key]; found {
				t.Fatalf("unexpected %s in %s", key, data)
			}
		}
		status.SessionID = "absent"
		if status.Hello().Busy {
			t.Fatal("missing session inherited device busy")
		}
	}
}

func TestReadyEventMatchesSnapshot(t *testing.T) {
	for _, snapshot := range []ReadySnapshot{
		{HostID: "h", HostName: "desk"},
		{HostID: "h", HostName: "desk", SessionID: "s", Cwd: "/w", AgentDisplay: &AgentDisplay{Version: "1", ShowResolvedModel: new(false)},
			Models: map[string]any{"currentModelId": "model"}, Modes: []any{}, ConfigOptions: []any{}},
	} {
		data, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		var want Event
		if err := json.Unmarshal(data, &want); err != nil {
			t.Fatal(err)
		}
		want["type"] = "ready"
		data, err = json.Marshal(snapshot.Event())
		if err != nil {
			t.Fatal(err)
		}
		var got Event
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
