package session

// ExtensionPrefix is reserved for actions compiled into a specific provider.
// Unrecognized paths do not dispatch arbitrary agent RPC methods.
const ExtensionPrefix = "/api/extensions/"

// ExtensionTargetFields are the only GET parameters forwarded by the Hub
// and checked for duplicate values by the Host. Credentials stay at the Hub.
func ExtensionTargetFields() []string {
	return []string{"sessionId", "session_id", "runtimeId", "sourceSessionId", "cwd", "sourceCwd"}
}

// ExtensionPaths maps pre-v10 URLs to their public names. The Host mounts
// both names on the same guarded handler. Only the compatibility layer uses
// this table. New providers register directly under their own namespace.
func ExtensionPaths() map[string]string {
	paths := map[string]string{}
	for _, path := range []string{
		"agents", "agents/default", "agents/toggle", "personas", "personas/delete",
		"settings", "billing", "btw", "recap", "feedback", "session/search",
		"skills/list", "skills/toggle", "skills/add", "skills/remove", "skills/reset",
		"skills/config", "skills/refresh-baseline", "hooks/list", "hooks/action", "workflows/list",
		"mcp/list", "mcp/toggle-tool", "mcp/call", "mcp/read-resource", "mcp/auth-status", "mcp/setup",
		"fs/list", "fs/read-file", "fs/exists", "fs/write-file", "fs/delete-file",
		"session/share", "session/state", "sessions/list", "prompt-history", "workspaces/list",
		"session-summaries/session-list", "session-resolve-worktree-resume", "session-import",
		"session-repair", "session-rehydrate", "session-add-local-workspace", "session-update-mcp-servers",
		"git/checkout-commit", "git/checkout-session-head", "git/current-commit", "pr/status",
		"git/worktree/remove", "git/worktree/apply", "git/worktree/list", "git/worktree/show",
		"git/worktree/create-from-worktree", "git/worktree/create-from-worktree-sync",
		"git/worktree/detach", "git/worktree/salvage", "git/worktree/clean-artifacts", "git/worktree/gc",
		"git/worktree/db/stats", "git/worktree/db/rebuild", "git/worktree/db/path",
	} {
		paths["/api/"+path] = ExtensionPrefix + "grok/" + path
	}
	for legacy, name := range map[string]string{
		"agent-restart": "restart", "extensions": "plugins", "session-plan": "plan",
		"set-mode": "mode/set", "toggle-plan-mode": "mode/toggle-plan", "permissions-reset": "mode/reset",
		"scheduler-delete": "scheduler/delete", "mcp-add": "mcp/add", "mcp-remove": "mcp/remove",
		"mcp-toggle": "mcp/toggle", "mcp-auth-trigger": "mcp/auth-trigger",
		"custom-models": "models/list", "custom-model": "models/upsert", "custom-model-delete": "models/delete",
		"model-filters": "models/filters", "set-model-filters": "models/set-filters", "set-default-model": "models/set-default",
	} {
		paths["/api/"+legacy] = ExtensionPrefix + "grok/" + name
	}
	for _, action := range []string{"list", "toggle", "flush", "dream", "rewrite", "forget"} {
		paths["/api/memory-"+action] = ExtensionPrefix + "grok/memory/" + action
	}
	for _, action := range []string{"set", "status", "pause", "resume", "clear"} {
		paths["/api/goal/"+action] = "/api/host/goal/" + action
	}
	return paths
}
