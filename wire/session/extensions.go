package session

import "strings"

// Extension names describe known, compiled actions. No URLs or executable
// entry points are negotiated. A read grant alone never permits a mutation.
//
//capri:capability
const (
	LiteralSlashBlock   = "literalSlashBlock"
	QueueShell          = "queueShell"
	Shell               = "shell"
	ImageHandshake      = "imageHandshake"
	LiteralSlashPadding = "literalSlashPadding"
	GrokPersonas        = "grok.personas"
	GrokPersonasManage  = "grok.personas.manage"
	GrokMemory          = "grok.memory"
	GrokMemoryManage    = "grok.memory.manage"
	GrokSettings        = "grok.settings"
	GrokSettingsManage  = "grok.settings.manage"
	GrokModels          = "grok.models"
	GrokModelsManage    = "grok.models.manage"
	GrokFs              = "grok.fs"
	GrokTerminal        = "grok.terminal"
	GrokTerminalManage  = "grok.terminal.manage"
	HostGoal            = "host.goal"
	HostGoalManage      = "host.goal.manage"
	GrokHistorySearch   = "grok.historySearch"
	GrokMode            = "grok.mode"
	GrokBtw             = "grok.btw"
	GrokRecap           = "grok.recap"
	GrokScheduler       = "grok.scheduler"
	GrokMedia           = "grok.media"
	GrokLoop            = "grok.loop"
	GrokRestart         = "grok.restart"
	GrokPlan            = "grok.plan"
)

// NativeExtensionAllowed requires both an action and its declared dependency.
func NativeExtensionAllowed(caps map[string]bool, key string) bool {
	if !caps[key] {
		return false
	}
	base := NativeExtensionDependency(key)
	return base == "" || caps[base]
}

// NativeExtensionDependency also supplies the generated client contract.
// An empty result means the action has no additional required grant.
func NativeExtensionDependency(key string) string {
	if base, management := strings.CutSuffix(key, ".manage"); management {
		return base
	}
	switch key {
	case CatalogMcpToggleTool:
		return CatalogMcpManage
	case CatalogPluginsToggle, CatalogPluginsCheck, CatalogPluginsUpdate:
		return CatalogPluginsManage
	case GrokMode:
		return Permissions
	}
	return ""
}
