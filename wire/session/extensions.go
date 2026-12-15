package session

import "strings"

// Extension names describe known, compiled actions. No URLs or executable
// entry points are negotiated. A read grant alone never permits a mutation.
//
//capri:since 9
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
	GrokSearch          = "grok.search"
)

// LegacyExtensionGrant projects the pre-v10 provider API and its two
// unqualified flags. Other namespaces are authorized by the registered
// action or Host capability, independently of the old group switch.
func LegacyExtensionGrant(info RuntimeInfo, key string, bound bool) (enabled, handled bool) {
	owner := bound && info.Available && info.ID == "grok"
	switch {
	case key == GrokExtensions:
		return owner && info.Capabilities[key], true
	case key == Billing:
		return owner && NativeExtensionAllowed(info.Capabilities, GrokBilling), true
	case strings.HasPrefix(key, "grok."):
		return owner && NativeExtensionAllowed(info.Capabilities, key), true
	default:
		return false, false
	}
}

// NativeExtensionAllowed resolves dependencies after the Host has verified
// that this driver owns the in-process native backend. The legacy group can
// veto these actions but cannot grant them.
func NativeExtensionAllowed(caps map[string]bool, key string) bool {
	if enabled, present := caps[GrokExtensions]; present && !enabled {
		return false
	}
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
	case GrokMode:
		return Permissions
	case GrokBilling:
		return Billing
	case GrokMcpCall, GrokMcpAuth:
		return GrokMcp
	}
	return ""
}
