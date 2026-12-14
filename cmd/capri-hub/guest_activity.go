package main

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/AgentsHarness/capri-hub/internal/hub"
	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

// Return only the watched session's runtime and its read capabilities.
// A pre-v8 host can still advertise its legacy read surface. Old hubs
// omit guestActivity and must never be probed with a write or a 403 retry.
func guestActivityCatalog(raw, out map[string]any, runtimeID string) {
	out["guestActivity"] = true
	runtimes, ok := raw["runtimes"].([]any)
	if runtimeID != "" {
		out["runtimeId"] = runtimeID
	}
	if !ok || runtimeID == "" {
		return
	}
	catalog := []any{}
	for _, entry := range runtimes {
		item, _ := entry.(map[string]any)
		id, _ := item["id"].(string)
		if id != runtimeID {
			continue
		}
		caps, _ := item["capabilities"].(map[string]any)
		allowed := map[string]bool{}
		for _, k := range []string{capri.TaskList, capri.SubagentList, capri.TaskProbe, capri.TaskOutput, capri.SessionInfo, capri.SessionStats, capri.SessionUsage, capri.ContextUsageCap} {
			if val, ok := caps[k].(bool); ok {
				allowed[k] = val
			}
		}
		// Only older clients needed the native group to identify legacy
		// activity reads. A v9 runtime never conveys private grants here.
		if version, _ := item["capabilityVersion"].(float64); version < 9 {
			if group, ok := caps[capri.GrokExtensions].(bool); ok {
				allowed[capri.GrokExtensions] = group
			}
		}
		catalog = append(catalog, map[string]any{"id": id, "available": item["available"] == true, "capabilityVersion": item["capabilityVersion"], "capabilities": allowed})
	}
	if len(catalog) > 0 {
		out["runtimes"] = catalog
	}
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
	taskCount := len(a.Tasks.Items)
	a.Tasks.Items = slices.DeleteFunc(a.Tasks.Items, func(t capri.ActivityTask) bool { return t.SessionID != target || t.TaskID == "" })
	if len(a.Tasks.Items) != taskCount {
		a.Tasks.Complete = false
	}
	if !a.Tasks.Complete || !a.Probe.Complete || a.Tasks.State != "ok" || a.Probe.State != "ok" {
		a.Detached = nil
	}
	agentCount := len(a.Subagents.Items)
	a.Subagents.Items = slices.DeleteFunc(a.Subagents.Items, func(row capri.ActivitySubagent) bool {
		return row.ParentSessionID != target || row.SubagentID == "" || row.ChildSessionID == target || a.Subagents.State != "ok"
	})
	if len(a.Subagents.Items) != agentCount {
		a.Subagents.Complete = false
	}
	// Process identities and raw logs are not needed to suppress duplicate
	// history rows. Only list an ID in the hint when the probe also saw it.
	alive := map[string]bool{}
	for i, p := range a.Probe.Items {
		alive[p.TaskID] = true
		a.Probe.Items[i] = capri.ActivityProcess{TaskID: p.TaskID}
	}
	if a.Detached != nil {
		detached := []capri.ActivityProcess{}
		for _, p := range *a.Detached {
			if alive[p.TaskID] {
				detached = append(detached, capri.ActivityProcess{TaskID: p.TaskID})
			}
		}
		a.Detached = &detached
	}
	for _, row := range a.Subagents.Items {
		h.NoteGuestChild(host, target, row.ChildSessionID)
	}
	return json.Marshal(data)
}

func guestLegacyActivity(h *hub.Hub, host, target, path string, request, body []byte) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	if obj["ok"] != true {
		return []byte(`{"ok":false}`), nil
	}
	if id, _ := obj["sessionId"].(string); id != "" && id != target {
		return nil, errors.New("invalid target")
	}
	result := map[string]any{"ok": true, "sessionId": target}
	if path == "/api/task-output" {
		raw, _ := obj["task"].(map[string]any)
		var req capri.ActivityRequest
		if json.Unmarshal(request, &req) != nil || req.TaskID == "" || raw == nil || !activityOwner(raw, target) || raw["taskId"] != req.TaskID && raw["task_id"] != req.TaskID {
			return nil, errors.New("invalid output owner")
		}
		task := publicActivityFields(raw, "command", "description", "output", "completed", "running", "failed", "truncated")
		task["taskId"] = req.TaskID
		result["task"] = task
		return json.Marshal(result)
	}
	if path == "/api/session-running-tasks" {
		for _, key := range []string{"events", "detached"} {
			rows, _ := obj[key].([]any)
			ids := []any{}
			for _, v := range rows {
				if row, ok := v.(map[string]any); ok && activityOwner(row, target) {
					ids = append(ids, publicActivityFields(row, "taskId", "running"))
				}
			}
			result[key] = ids
		}
		return json.Marshal(result)
	}
	for i := 0; i < 3; i++ {
		next, ok := obj["result"].(map[string]any)
		if !ok {
			break
		}
		obj = next
	}
	key := "tasks"
	if path == "/api/subagent/list-running" {
		key = "subagents"
	}
	rows, ok := obj[key].([]any)
	if !ok {
		return nil, errors.New("invalid activity array")
	}
	filtered := []any{}
	for _, v := range rows {
		row, ok := v.(map[string]any)
		if !ok || !activityOwner(row, target) {
			continue
		}
		if key == "tasks" {
			filtered = append(filtered, publicActivityFields(row, "taskId", "task_id", "command", "display_command", "description", "running", "failed", "status", "completed", "is_backgrounded", "exit_code", "end_time", "signal", "explicitly_killed"))
		} else {
			filtered = append(filtered, publicActivityFields(row, "subagentId", "subagent_id", "childSessionId", "child_session_id", "parentSessionId", "parent_session_id", "subagentType", "subagent_type", "description", "startedAtEpochMs", "durationMs", "turnCount", "toolCallCount", "tokensUsed", "contextWindowTokens", "contextUsagePct", "errorCount"))
		}
	}
	result["result"] = map[string]any{key: filtered}
	encoded, err := json.Marshal(result)
	if err == nil && key == "subagents" {
		h.NoteRunningSubagents(host, target, encoded)
	}
	return encoded, err
}

func activityOwner(row map[string]any, target string) bool {
	for _, key := range []string{"owner_session_id", "ownerSessionId", "session_id", "sessionId", "parentSessionId", "parent_session_id"} {
		if id, ok := row[key].(string); ok && id != "" && id != target {
			return false
		}
	}
	return true
}

func publicActivityFields(row map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, key := range keys {
		if val, ok := row[key]; ok {
			out[key] = val
		}
	}
	return out
}
