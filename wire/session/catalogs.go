package session

// Native inventories use the selected session's workspace and runtime process.
const (
	CodexSkillsPath      = "/api/extensions/codex/skills/list"
	CodexSkillTogglePath = "/api/extensions/codex/skills/toggle"
	CodexMcpPath         = "/api/extensions/codex/mcp/list"
	CodexMcpReadPath     = "/api/extensions/codex/mcp/read-resource"
	CodexMcpCallPath     = "/api/extensions/codex/mcp/call"
	CodexPluginsPath     = "/api/extensions/codex/plugins/list"
	CodexHooksPath       = "/api/extensions/codex/hooks/list"
	DSHMcpPath           = "/api/extensions/dsh/mcp/list"
	DSHMcpReadPath       = "/api/extensions/dsh/mcp/read-resource"
	DSHMcpCallPath       = "/api/extensions/dsh/mcp/call"
	DSHPluginsPath       = "/api/extensions/dsh/plugins/list"
	DSHAgentsPath        = "/api/extensions/dsh/agents/list"
	DSHWorkflowsPath     = "/api/extensions/dsh/workflows/list"
	AGYMcpPath           = "/api/extensions/agy/mcp/list"
	AGYMcpManagePath     = "/api/extensions/agy/mcp/manage"
	AGYPluginsPath       = "/api/extensions/agy/plugins/list"
	AGYPluginsManagePath = "/api/extensions/agy/plugins/manage"
	AGYSkillsPath        = "/api/extensions/agy/skills/list"
	AGYHooksPath         = "/api/extensions/agy/hooks/list"
)

//capri:capability
const (
	CodexSkills       = "codex.skills"
	CodexSkillsManage = "codex.skills.manage"
	CodexMcp          = "codex.mcp"
	CodexMcpCall      = "codex.mcp.call"
	CodexPlugins      = "codex.plugins"
	CodexHooks        = "codex.hooks"
	DSHMcp            = "dsh.mcp"
	DSHMcpCall        = "dsh.mcp.call"
	DSHPlugins        = "dsh.plugins"
	DSHAgents         = "dsh.agents"
	DSHWorkflows      = "dsh.workflows"
	AGYMcp            = "agy.mcp"
	AGYMcpManage      = "agy.mcp.manage"
	AGYPlugins        = "agy.plugins"
	AGYPluginsManage  = "agy.plugins.manage"
	AGYSkills         = "agy.skills"
	AGYHooks          = "agy.hooks"
)
