package session

const (
	CodexMemoryPath            = "/api/extensions/codex/memory/read"
	CodexMemoryManagePath      = "/api/extensions/codex/memory/manage"
	CodexContextPath           = "/api/extensions/codex/context/read"
	CodexSubmissionsPath       = "/api/extensions/codex/submissions/read"
	CodexSubmissionsManagePath = "/api/extensions/codex/submissions/manage"
	CodexTurnsPath             = "/api/extensions/codex/turns/read"
	CodexTurnsManagePath       = "/api/extensions/codex/turns/manage"
	CodexFilesPath             = "/api/extensions/codex/files/read"
	CodexProcessesPath         = "/api/extensions/codex/processes/read"
	CodexRealtimePath          = "/api/extensions/codex/realtime/read"
	CodexRealtimeManagePath    = "/api/extensions/codex/realtime/manage"
	CodexProcessInputPath      = "/api/extensions/codex/processes/input"
	CodexProcessWatchPath      = "/api/extensions/codex/files/watch"
	CodexSamplePath            = "/api/extensions/codex/turns/sample"
)

//capri:capability
const (
	CodexMemory            = "codex.memory"
	CodexMemoryManage      = "codex.memory.manage"
	CodexContext           = "codex.context"
	CodexSubmissions       = "codex.submissions"
	CodexSubmissionsManage = "codex.submissions.manage"
	CodexTurns             = "codex.turns"
	CodexTurnsManage       = "codex.turns.manage"
	CodexFiles             = "codex.files"
	CodexProcesses         = "codex.processes"
	CodexProcessesManage   = "codex.processes.manage"
	CodexRealtime          = "codex.realtime"
	CodexRealtimeManage    = "codex.realtime.manage"
)
