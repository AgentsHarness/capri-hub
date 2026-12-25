package session

// Generic runtime catalogs route by the target session's owning runtimeId.
const CatalogPrefix = "/api/session/catalog/"

const (
	CatalogMcpPath           = "/api/session/catalog/mcp/list"
	CatalogMcpManagePath     = "/api/session/catalog/mcp/manage"
	CatalogPluginsPath       = "/api/session/catalog/plugins/list"
	CatalogPluginsManagePath = "/api/session/catalog/plugins/manage"
	CatalogSkillsPath        = "/api/session/catalog/skills/list"
	CatalogSkillsManagePath  = "/api/session/catalog/skills/manage"
	CatalogAgentsPath        = "/api/session/catalog/agents/list"
	CatalogHooksPath             = "/api/session/catalog/hooks/list"
	CatalogHooksManagePath       = "/api/session/catalog/hooks/manage"
	CatalogWorkflowsPath         = "/api/session/catalog/workflows/list"
	CatalogChangesPath           = "/api/session/catalog/changes"
	CatalogPermissionsPath       = "/api/session/catalog/permissions/list"
	CatalogPermissionsManagePath = "/api/session/catalog/permissions/manage"
	CatalogInboxPath             = "/api/session/catalog/inbox/list"
	CatalogInboxManagePath       = "/api/session/catalog/inbox/manage"
	CatalogSettingsPath          = "/api/session/catalog/settings/read"
)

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
)

//capri:capability
const (
	CatalogMcp           = "catalog.mcp"
	CatalogMcpManage     = "catalog.mcp.manage"
	CatalogPlugins       = "catalog.plugins"
	CatalogPluginsManage = "catalog.plugins.manage"
	CatalogPluginsToggle = "catalog.plugins.toggle"
	CatalogPluginsCheck  = "catalog.plugins.check"
	CatalogPluginsUpdate = "catalog.plugins.update"
	CatalogSkills        = "catalog.skills"
	CatalogSkillsManage  = "catalog.skills.manage"
	CatalogAgents        = "catalog.agents"
	CatalogHooks             = "catalog.hooks"
	CatalogHooksManage       = "catalog.hooks.manage"
	CatalogWorkflows         = "catalog.workflows"
	CatalogChanges           = "catalog.changes"
	CatalogPermissions       = "catalog.permissions"
	CatalogPermissionsManage = "catalog.permissions.manage"
	CatalogInbox             = "catalog.inbox"
	CatalogInboxManage       = "catalog.inbox.manage"
	CatalogSettings          = "catalog.settings"
	CodexSkills              = "codex.skills"
	CodexSkillsManage    = "codex.skills.manage"
	CodexMcp             = "codex.mcp"
	CodexMcpCall         = "codex.mcp.call"
	CodexPlugins         = "codex.plugins"
	CodexHooks           = "codex.hooks"
	DSHMcp               = "dsh.mcp"
	DSHMcpCall           = "dsh.mcp.call"
	DSHPlugins           = "dsh.plugins"
	DSHAgents            = "dsh.agents"
	DSHWorkflows         = "dsh.workflows"
)
