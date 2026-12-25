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
	GrokAgents          = "grok.agents"
	GrokAgentsManage    = "grok.agents.manage"
	GrokPersonas        = "grok.personas"
	GrokPersonasManage  = "grok.personas.manage"
	GrokMemory          = "grok.memory"
	GrokMemoryManage    = "grok.memory.manage"
	GrokSettings        = "grok.settings"
	GrokSettingsManage  = "grok.settings.manage"
	GrokModels          = "grok.models"
	GrokModelsManage    = "grok.models.manage"
	GrokMcp             = "grok.mcp"
	GrokMcpManage       = "grok.mcp.manage"
	GrokSkills          = "grok.skills"
	GrokSkillsManage    = "grok.skills.manage"
	GrokHooks           = "grok.hooks"
	GrokHooksManage     = "grok.hooks.manage"
	GrokWorkflows       = "grok.workflows"
	GrokWorkflowsManage = "grok.workflows.manage"
	GrokFs              = "grok.fs"
	GrokFsManage        = "grok.fs.manage"
	GrokGit             = "grok.git"
	GrokGitManage       = "grok.git.manage"
	GrokSessions        = "grok.sessions"
	GrokSessionsManage  = "grok.sessions.manage"
	HostGoal            = "host.goal"
	HostGoalManage      = "host.goal.manage"
	GrokMcpCall         = "grok.mcp.call"
	GrokMcpAuth         = "grok.mcp.auth"
	GrokPlugins         = "grok.plugins"
	GrokBilling         = "grok.billing"
	GrokHistorySearch   = "grok.historySearch"
	GrokMode            = "grok.mode"
	GrokBtw             = "grok.btw"
	GrokRecap           = "grok.recap"
	GrokScheduler       = "grok.scheduler"
	GrokMedia           = "grok.media"
	GrokLoop            = "grok.loop"
	GrokRestart         = "grok.restart"
	GrokFeedback        = "grok.feedback"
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
	case CatalogPluginsToggle, CatalogPluginsCheck, CatalogPluginsUpdate:
		return CatalogPluginsManage
	case GrokMode:
		return Permissions
	case GrokBilling:
		return Billing
	case CodexMcpCall, CodexMcpAuth, CodexMcpStream:
		return CodexMcp
	case DSHMcpCall, DSHMcpAuth:
		return DSHMcp
	case PiMcpCall, PiMcpAuth:
		return PiMcp
	case GrokMcpCall, GrokMcpAuth:
		return GrokMcp
	case GrokPluginsInspect:
		return GrokPlugins
	case GrokSubagent:
		return SubagentList
	}
	return ""
}
