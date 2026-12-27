//capri:module catalogs
package session

// Generic runtime catalogs route by the target session's owning runtimeId,
// or directly by runtimeId for RuntimeScoped extensions.
const CatalogPrefix = "/api/session/catalog/"

const (
	CatalogMcpPath               = "/api/session/catalog/mcp/list"
	CatalogMcpManagePath         = "/api/session/catalog/mcp/manage"
	CatalogPluginsPath           = "/api/session/catalog/plugins/list"
	CatalogPluginsManagePath     = "/api/session/catalog/plugins/manage"
	CatalogSkillsPath            = "/api/session/catalog/skills/list"
	CatalogSkillsManagePath      = "/api/session/catalog/skills/manage"
	CatalogAgentsPath            = "/api/session/catalog/agents/list"
	CatalogAgentsManagePath      = "/api/session/catalog/agents/manage"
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

//capri:capability
const (
	CatalogMcp               = "catalog.mcp"
	CatalogMcpManage         = "catalog.mcp.manage"
	CatalogMcpToggleTool     = "catalog.mcp.toggleTool"
	CatalogPlugins           = "catalog.plugins"
	CatalogPluginsManage     = "catalog.plugins.manage"
	CatalogPluginsToggle     = "catalog.plugins.toggle"
	CatalogPluginsCheck      = "catalog.plugins.check"
	CatalogPluginsUpdate     = "catalog.plugins.update"
	CatalogSkills            = "catalog.skills"
	CatalogSkillsManage      = "catalog.skills.manage"
	CatalogAgents            = "catalog.agents"
	CatalogAgentsManage      = "catalog.agents.manage"
	CatalogHooks             = "catalog.hooks"
	CatalogHooksManage       = "catalog.hooks.manage"
	CatalogWorkflows         = "catalog.workflows"
	CatalogWorkflowsManage   = "catalog.workflows.manage"
	CatalogChanges           = "catalog.changes"
	CatalogPermissions       = "catalog.permissions"
	CatalogPermissionsManage = "catalog.permissions.manage"
	CatalogInbox             = "catalog.inbox"
	CatalogInboxManage       = "catalog.inbox.manage"
	CatalogSettings          = "catalog.settings"
)

type CatalogMcpTool struct {
	Name        string         `json:"name"`
	DisplayName string         `json:"displayName,omitempty"`
	Description string         `json:"description,omitempty"`
	Enabled     *bool          `json:"enabled,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

type CatalogMcpResource struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	URI         string `json:"uri,omitempty"`
	URITemplate string `json:"uriTemplate,omitempty"`
}

type CatalogMcpServer struct {
	Name              string               `json:"name"`
	DisplayName       string               `json:"displayName,omitempty"`
	Source            string               `json:"source,omitempty"`
	SourceLabel       string               `json:"sourceLabel,omitempty"`
	Enabled           *bool                `json:"enabled,omitempty"`
	Status            string               `json:"status,omitempty"`
	AuthRequired      bool                 `json:"authRequired,omitempty"`
	SetupRequired     bool                 `json:"setupRequired,omitempty"`
	ToolCount         *int                 `json:"toolCount,omitempty"`
	Tools             []CatalogMcpTool     `json:"tools,omitempty"`
	Resources         []CatalogMcpResource `json:"resources,omitempty"`
	ResourceTemplates []CatalogMcpResource `json:"resourceTemplates,omitempty"`
	ResourceError     string               `json:"resourceError,omitempty"`
	ToolsError        string               `json:"toolsError,omitempty"`
}

type CatalogPlugin struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name"`
	Source       string `json:"source,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty"`
	Description  string `json:"description,omitempty"`
	Status       string `json:"status,omitempty"`
	Version      string `json:"version,omitempty"`
	CanToggle    *bool  `json:"canToggle,omitempty"`
	UpdateTarget string `json:"updateTarget,omitempty"`
	Outdated     bool   `json:"outdated,omitempty"`
}

type CatalogSkill struct {
	ID            string `json:"id,omitempty"`
	Name          string `json:"name"`
	Source        string `json:"source,omitempty"`
	Description   string `json:"description,omitempty"`
	Scope         string `json:"scope,omitempty"`
	QualifiedName string `json:"qualifiedName,omitempty"`
	ArgHint       string `json:"argHint,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
	UserInvocable *bool  `json:"userInvocable,omitempty"`
	Content       string `json:"content,omitempty"`
	CanToggle     *bool  `json:"canToggle,omitempty"`
}

type CatalogHook struct {
	Name        string `json:"name"`
	Event       string `json:"event,omitempty"`
	HandlerType string `json:"handlerType,omitempty"`
	Matcher     string `json:"matcher,omitempty"`
	Command     string `json:"command,omitempty"`
	URL         string `json:"url,omitempty"`
	Source      string `json:"source,omitempty"`
	SourceDir   string `json:"sourceDir,omitempty"`
	TrustStatus string `json:"trustStatus,omitempty"`
	PluginID    string `json:"pluginId,omitempty"`
	TimeoutMs   *int64 `json:"timeoutMs,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
	Pinned      bool   `json:"pinned,omitempty"`
	CanToggle   *bool  `json:"canToggle,omitempty"`
}

type CatalogHooksPayload struct {
	Hooks          []CatalogHook `json:"hooks"`
	ProjectTrusted *bool         `json:"projectTrusted,omitempty"`
	LoadErrors     []string      `json:"loadErrors,omitempty"`
}

type CatalogAgent struct {
	Name            string   `json:"name"`
	Description     string   `json:"description,omitempty"`
	Scope           string   `json:"scope,omitempty"`
	Path            string   `json:"path,omitempty"`
	Enabled         bool     `json:"enabled"`
	Builtin         bool     `json:"builtin,omitempty"`
	IsDefault       bool     `json:"isDefault,omitempty"`
	Active          bool     `json:"active,omitempty"`
	Model           string   `json:"model,omitempty"`
	Effort          string   `json:"effort,omitempty"`
	PromptMode      string   `json:"promptMode,omitempty"`
	PromptPreview   string   `json:"promptPreview,omitempty"`
	PromptBody      string   `json:"promptBody,omitempty"`
	PromptTruncated bool     `json:"promptTruncated,omitempty"`
	Tools           []string `json:"tools,omitempty"`
	ToolsDeclared   bool     `json:"toolsDeclared,omitempty"`
	DisallowedTools []string `json:"disallowedTools,omitempty"`
	Skills          []string `json:"skills,omitempty"`
	Isolation       string   `json:"isolation,omitempty"`
}

type CatalogWorkflowMember struct {
	Label   string `json:"label"`
	Phase   string `json:"phase,omitempty"`
	Outcome string `json:"outcome,omitempty"`
}

type CatalogWorkflow struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description,omitempty"`
	WhenToUse   string                  `json:"when_to_use,omitempty"`
	Source      string                  `json:"source,omitempty"`
	Scope       string                  `json:"scope,omitempty"`
	Path        string                  `json:"path,omitempty"`
	RunID       string                  `json:"runId,omitempty"`
	Status      string                  `json:"status,omitempty"`
	Members     []CatalogWorkflowMember `json:"members,omitempty"`
}

type CatalogDiffFile struct {
	Path      string `json:"path"`
	Patch     string `json:"patch"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Status    string `json:"status,omitempty"`
}

type CatalogChangesPayload struct {
	Files []CatalogDiffFile `json:"files"`
}

type CatalogPermissionRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"`
}

type CatalogSavedPermission struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	CreatedAt *int64 `json:"createdAt,omitempty"`
	UpdatedAt *int64 `json:"updatedAt,omitempty"`
}

type CatalogPermissionsPayload struct {
	SessionRules []CatalogPermissionRule  `json:"sessionRules"`
	Saved        []CatalogSavedPermission `json:"saved"`
}

type CatalogInboxItem struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Delivery   string `json:"delivery"`
	Text       string `json:"text"`
	ImageCount *int   `json:"imageCount,omitempty"`
	PromptID   string `json:"promptId,omitempty"`
	CreatedAt  *int64 `json:"createdAt,omitempty"`
}

type CatalogSettingItem struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Value any    `json:"value"`
}

type CatalogSettingSection struct {
	Title string               `json:"title"`
	Items []CatalogSettingItem `json:"items"`
}

type CatalogSettingsPayload struct {
	Readonly bool                    `json:"readonly"`
	Source   string                  `json:"source,omitempty"`
	Sections []CatalogSettingSection `json:"sections"`
}
