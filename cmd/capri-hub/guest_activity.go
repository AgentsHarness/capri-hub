package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/AgentsHarness/capri-hub/internal/hub"
	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

// Return only the watched session's runtime and its read capabilities.
func guestActivityCatalog(runtimes []capri.RuntimeInfo, runtimeID string) []capri.GuestRuntimeInfo {
	if runtimeID == "" {
		return nil
	}
	for _, info := range runtimes {
		if info.ID != runtimeID {
			continue
		}
		allowed := map[string]bool{}
		for _, key := range []string{capri.TaskList, capri.SubagentList, capri.TaskProbe, capri.TaskOutput,
			capri.LiveTaskCensus, capri.TaskOutputLiveOnly, capri.SubagentReuse,
			capri.SessionInfo, capri.SessionPlan, capri.SessionStats, capri.SessionUsage, capri.ContextUsageCap} {
			if value, ok := info.Capabilities[key]; ok {
				allowed[key] = value
			}
		}
		return []capri.GuestRuntimeInfo{{
			ID: info.ID, Name: info.Name, Available: info.Available, CapabilityVersion: info.CapabilityVersion, Capabilities: allowed,
		}}
	}
	return nil
}

// A filtered registry can supply rows, but loses authority over absence. Never
// project payloads or authorize child sessions from a failed source.
func guestSource[T any](source *capri.ActivitySource[T], reject func(T) bool) {
	if source.State != capri.ActivityOK || source.Items == nil {
		source.Items = []T{}
		source.Complete = false
		if source.State == capri.ActivityUnsupported {
			source.Reason = ""
		} else {
			source.State = capri.ActivityFailed
			if source.Reason != "timeout" {
				source.Reason = "unavailable"
			}
		}
		return
	}
	source.Reason = ""
	count := len(source.Items)
	source.Items = slices.DeleteFunc(source.Items, reject)
	source.Complete = source.Complete && count == len(source.Items)
}

func guestActivity(h *hub.Hub, host, target string, body []byte) ([]byte, error) {
	var data struct {
		OK     bool           `json:"ok"`
		Result capri.Activity `json:"result"`
	}
	if json.Unmarshal(body, &data) != nil || !data.OK || data.Result.SessionID != target {
		return nil, errors.New("invalid activity target")
	}
	a := &data.Result
	guestSource(&a.Tasks, func(row capri.ActivityTask) bool {
		return row.SessionID != target || row.TaskID == ""
	})
	guestSource(&a.Subagents, func(row capri.ActivitySubagent) bool {
		return row.ParentSessionID != target || row.SubagentID == "" || row.ChildSessionID == target
	})
	guestSource(&a.Probe, func(row capri.ActivityProcess) bool { return row.TaskID == "" })
	// Only task IDs are needed to suppress duplicate history rows.
	unowned := map[string]bool{}
	for i, p := range a.Probe.Items {
		unowned[p.TaskID] = true
		a.Probe.Items[i] = capri.ActivityProcess{TaskID: p.TaskID}
	}
	for _, task := range a.Tasks.Items {
		delete(unowned, task.TaskID)
	}
	if !a.Tasks.Complete || !a.Probe.Complete {
		a.Detached = nil
	} else if a.Detached != nil {
		for i, p := range *a.Detached {
			if !unowned[p.TaskID] {
				a.Detached = nil
				break
			}
			(*a.Detached)[i] = capri.ActivityProcess{TaskID: p.TaskID}
		}
	}
	for _, row := range a.Subagents.Items {
		h.NoteGuestChild(host, target, row.ChildSessionID)
	}
	return json.Marshal(data)
}

func guestTaskOutput(target string, request, body []byte) ([]byte, error) {
	var response struct {
		OK        bool            `json:"ok"`
		SessionID string          `json:"sessionId"`
		Task      json.RawMessage `json:"task"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, err
	}
	if !response.OK {
		return []byte(`{"ok":false}`), nil
	}
	var req capri.ActivityRequest
	if json.Unmarshal(request, &req) != nil || req.SessionID != target || req.TaskID == "" ||
		response.SessionID != "" && response.SessionID != target {
		return nil, errors.New("invalid output target")
	}
	var task capri.TaskLog
	decoder := json.NewDecoder(bytes.NewReader(response.Task))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&task) != nil || task.TaskID != req.TaskID || task.Completed && task.Running {
		return nil, errors.New("invalid output owner")
	}
	// Explicitly select what a guest sees, including when TaskLog grows.
	public := capri.TaskLog{TaskID: task.TaskID, Command: task.Command, Description: task.Description,
		Output: task.Output, Completed: task.Completed, Running: task.Running, Failed: task.Failed, Truncated: task.Truncated}
	return json.Marshal(map[string]any{"ok": true, "sessionId": target, "task": public})
}
