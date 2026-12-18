package session

const (
	PiSessionPath        = "/api/extensions/pi/session/read"
	PiSessionManagePath  = "/api/extensions/pi/session/manage"
	PiSessionImportPath  = "/api/extensions/pi/session/import"
	PiSettingsPath       = "/api/extensions/pi/settings/read"
	PiSettingsManagePath = "/api/extensions/pi/settings/manage"
	PiPackagesPath       = "/api/extensions/pi/packages/read"
	PiPackagesManagePath = "/api/extensions/pi/packages/manage"
	PiToolsPath          = "/api/extensions/pi/tools/read"
	PiToolsManagePath    = "/api/extensions/pi/tools/manage"
	PiMcpPath            = "/api/extensions/pi/mcp/list"
	PiMcpReadPath        = "/api/extensions/pi/mcp/read-resource"
	PiMcpCallPath        = "/api/extensions/pi/mcp/call"
	PiMcpManagePath      = "/api/extensions/pi/mcp/manage"
	PiMcpAuthPath        = "/api/extensions/pi/mcp/auth"
	PiSkillsPath         = "/api/extensions/pi/skills/list"
	PiPluginsPath        = "/api/extensions/pi/plugins/list"
	PiRetryAbortPath     = "/api/extensions/pi/session/abort-retry"
)

//capri:capability
const (
	PiSession        = "pi.session"
	PiSessionManage  = "pi.session.manage"
	PiSettings       = "pi.settings"
	PiSettingsManage = "pi.settings.manage"
	PiPackages       = "pi.packages"
	PiPackagesManage = "pi.packages.manage"
	PiTools          = "pi.tools"
	PiToolsManage    = "pi.tools.manage"
	PiMcp            = "pi.mcp"
	PiMcpCall        = "pi.mcp.call"
	PiMcpManage      = "pi.mcp.manage"
	PiMcpAuth        = "pi.mcp.auth"
	PiSkills         = "pi.skills"
	PiPlugins        = "pi.plugins"
)
