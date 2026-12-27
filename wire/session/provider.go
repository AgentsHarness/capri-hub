package session

// ExtensionPrefix is reserved for actions compiled into a specific provider.
// Unrecognized paths do not dispatch arbitrary agent RPC methods.
const ExtensionPrefix = "/api/extensions/"

// ExtensionTargetFields are the only GET parameters forwarded by the Hub
// and checked for duplicate values by the Host. Credentials stay at the Hub.
func ExtensionTargetFields() []string {
	return []string{"sessionId", "session_id", "runtimeId", "sourceSessionId", "cwd", "sourceCwd"}
}

// Private actions are mounted only under their owning runtime.
const (
	GrokBtwPath             = "/api/extensions/grok/btw"
	GrokFSReadFilePath      = "/api/extensions/grok/fs/read-file"
	GrokMemoryDreamPath     = "/api/extensions/grok/memory/dream"
	GrokMemoryFlushPath     = "/api/extensions/grok/memory/flush"
	GrokMemoryForgetPath    = "/api/extensions/grok/memory/forget"
	GrokMemoryListPath      = "/api/extensions/grok/memory/list"
	GrokMemoryRewritePath   = "/api/extensions/grok/memory/rewrite"
	GrokMemoryTogglePath    = "/api/extensions/grok/memory/toggle"
	GrokModeResetPath       = "/api/extensions/grok/mode/reset"
	GrokModeSetPath         = "/api/extensions/grok/mode/set"
	GrokModeTogglePlanPath  = "/api/extensions/grok/mode/toggle-plan"
	GrokModelsDeletePath    = "/api/extensions/grok/models/delete"
	GrokModelsFiltersPath   = "/api/extensions/grok/models/filters"
	GrokModelsListPath      = "/api/extensions/grok/models/list"
	GrokModelsSetDefaultPath = "/api/extensions/grok/models/set-default"
	GrokModelsSetFiltersPath = "/api/extensions/grok/models/set-filters"
	GrokModelsUpsertPath    = "/api/extensions/grok/models/upsert"
	GrokPersonasPath        = "/api/extensions/grok/personas"
	GrokPersonasDeletePath  = "/api/extensions/grok/personas/delete"
	GrokPlanPath            = "/api/extensions/grok/plan"
	GrokRecapPath           = "/api/extensions/grok/recap"
	GrokRestartPath         = "/api/extensions/grok/restart"
	GrokSchedulerDeletePath = "/api/extensions/grok/scheduler/delete"
	GrokSessionSearchPath   = "/api/extensions/grok/session/search"
	GrokSettingsPath        = "/api/extensions/grok/settings"
	GrokTerminalPath        = "/api/extensions/grok/terminal"
	GrokTerminalManagePath  = "/api/extensions/grok/terminal/manage"
	HostGoalClearPath       = "/api/host/goal/clear"
	HostGoalPausePath       = "/api/host/goal/pause"
	HostGoalResumePath      = "/api/host/goal/resume"
	HostGoalSetPath         = "/api/host/goal/set"
	HostGoalStatusPath      = "/api/host/goal/status"
)
