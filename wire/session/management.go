package session

// Provider-specific management forms use fixed routes and distinct read,
// write and execution grants. Native method names stay inside the drivers.
const (
	GrokPluginsInspectPath = "/api/extensions/grok/plugins/inspect"
	GrokPluginsManagePath  = "/api/extensions/grok/plugins/manage"
	GrokSystemInspectPath  = "/api/extensions/grok/system/inspect"
	GrokSystemManagePath   = "/api/extensions/grok/system/manage"
	GrokBatchPath          = "/api/extensions/grok/batch"
	GrokTerminalPath       = "/api/extensions/grok/terminal"
	GrokTerminalManagePath = "/api/extensions/grok/terminal/manage"
	GrokChangesPath        = "/api/extensions/grok/changes"
	GrokChangesManagePath  = "/api/extensions/grok/changes/manage"
	GrokCodePath           = "/api/extensions/grok/code"
	GrokCloudPath          = "/api/extensions/grok/cloud"
	GrokCloudManagePath    = "/api/extensions/grok/cloud/manage"
	GrokDraftsPath         = "/api/extensions/grok/feedback/drafts"
	GrokDraftsManagePath   = "/api/extensions/grok/feedback/manage"
	GrokSubagentPath       = "/api/extensions/grok/subagent"
)

//capri:capability
const (
	GrokPluginsInspect = "grok.plugins.inspect"
	GrokPluginsManage  = "grok.plugins.manage"
	GrokSystem         = "grok.system"
	GrokSystemManage   = "grok.system.manage"
	GrokBatch          = "grok.batch"
	GrokTerminal       = "grok.terminal"
	GrokTerminalManage = "grok.terminal.manage"
	GrokChanges        = "grok.changes"
	GrokChangesManage  = "grok.changes.manage"
	GrokCode           = "grok.code"
	GrokCloud          = "grok.cloud"
	GrokCloudManage    = "grok.cloud.manage"
	GrokFeedbackManage = "grok.feedback.manage"
	GrokSubagent       = "grok.subagent"
)
