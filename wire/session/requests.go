package session

// Session paths are shared by direct and relayed HTTP. The Hub maintains
// a separate explicit allowlist for guest access.
const (
	EventsPath        = "/events"
	StatusPath        = "/api/status"
	RuntimesPath      = "/api/runtimes"
	RuntimeModelsPath = "/api/runtime-models"
	CommandsPath      = "/api/session/commands"
	CreatePath        = "/api/session"
	ListPath          = "/api/sessions"
	LoadPath          = "/api/session-load"
	ResumePath        = "/api/session-resume"
	StatePath         = "/api/session-state"
	UpdatesPath       = "/api/session-updates"
	RenamePath        = "/api/session-rename"
	ClosePath         = "/api/session-close"
	DeletePath        = "/api/session-delete"
	PromptPath        = "/api/prompt"
	CancelPath        = "/api/cancel"
	QueuePath         = "/api/queue/status"
	RespondPath       = "/api/client-response"
	SetModelPath      = "/api/set-model"
	WorkspacesPath    = "/api/session-summaries/workspace-list"
	RecentPath        = "/api/session-summaries/workspace-list-recent"
)

type Target struct {
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd,omitempty"`
}

type CommandsRequest struct {
	Target
	RuntimeID string `json:"runtimeId,omitempty"`
}

type LoadRequest struct {
	Target
	Meta map[string]any `json:"meta,omitempty"`
}

type RenameRequest struct {
	SessionID string `json:"sessionId"`
	Title     string `json:"title"`
}

type UpdatesRequest struct {
	Target
	SessionUpdatesOpts
}

type PromptRequest struct {
	SessionID string         `json:"sessionId,omitempty"`
	Blocks    []ContentBlock `json:"blocks"`
	PromptOpts
}

type RuntimeModelsRequest struct {
	RuntimeID string `json:"runtimeId"`
	SessionID string `json:"sessionId,omitempty"`
}

type ReportRequest struct {
	SessionID string `json:"sessionId,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	From      int64  `json:"from,omitempty"`
	To        int64  `json:"to,omitempty"`
}

type CancelRequest struct {
	// Optional: target session (defaults to the active session).
	SessionID string `json:"sessionId,omitempty"`
	// Optional session/cancel `_meta` seeds (grok reads them at
	// acp_agent.rs:2079-2108): cancelTrigger ("esc"|"ctrl_c"),
	// cancelSubagents (default true), rewindIfNoOutput / rewindIfPristine.
	// Only the keys the client sends are forwarded; absent = agent default.
	CancelTrigger    string `json:"cancelTrigger,omitempty"`
	CancelSubagents  *bool  `json:"cancelSubagents,omitempty"`
	RewindIfNoOutput *bool  `json:"rewindIfNoOutput,omitempty"`
	RewindIfPristine *bool  `json:"rewindIfPristine,omitempty"`
}

// ClientResponse echoes the identity and kind from PendingReq. Before v10
// clients omitted interactionKind and could send just the opaque request ID.
type ClientResponse struct {
	SessionID       string         `json:"sessionId,omitempty"`
	ReceivedAt      int64          `json:"receivedAt,omitempty"`
	RequestID       string         `json:"requestId"`
	InteractionKind string         `json:"interactionKind,omitempty"`
	Result          map[string]any `json:"result,omitempty"`
	Error           string         `json:"error,omitempty"`
}

type SetModelRequest struct {
	RuntimeID       string `json:"runtimeId,omitempty"`
	ModelID         string `json:"modelId"`
	ReasoningEffort string `json:"reasoningEffort,omitempty"`
	ContextWindow   uint64 `json:"contextWindow,omitempty"`
	SessionID       string `json:"sessionId,omitempty"`
}
