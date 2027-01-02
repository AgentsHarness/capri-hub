//capri:module events
package session

// Typed payload contracts for core browser events. These structs generate
// src/api/types/session.events.generated.ts so Host and FE share one schema
// for high-frequency, non-forwarded event envelopes.

type ImageRole = string

//capri:enum ImageRole
const (
	ImageRoleUser      = "user"
	ImageRoleAssistant = "assistant"
)

type EventErrorSource = string

//capri:enum EventErrorSource
const (
	EventErrorSourceAgent     = "agent"
	EventErrorSourceTransport = "transport"
)

type EventRecoveryAction = string

//capri:enum EventRecoveryAction
const (
	EventActionRestartAgent = "restart-agent"
)

type TrimmedActivity = string

//capri:enum TrimmedActivity
const (
	TrimmedActivityThinking   = "thinking"
	TrimmedActivityThoughtEnd = "thought_end"
	TrimmedActivityReplying   = "replying"
	TrimmedActivityTool       = "tool"
	TrimmedActivityToolEnd    = "tool_end"
	TrimmedActivityNone       = "none"
)

type TrimmedToolKind = string

//capri:enum TrimmedToolKind
const (
	TrimmedToolKindTool     = "tool"
	TrimmedToolKindWaiting  = "waiting"
	TrimmedToolKindSubagent = "subagent"
)

type TaskLifecycleKind = string

//capri:enum TaskLifecycleKind
const (
	TaskLifecycleStarted   = "started"
	TaskLifecycleCompleted = "completed"
)

type TaskLifecycleEventPayload struct {
	Kind       TaskLifecycleKind `json:"kind"`
	MsgSeq     int64             `json:"msgSeq,omitempty"`
	TaskID     string            `json:"taskId,omitempty"`
	ToolCallID string            `json:"toolCallId,omitempty"`
	Title      string            `json:"title"`
	Command    string            `json:"command,omitempty"`
	IsMonitor  bool              `json:"isMonitor,omitempty"`
	Failed     bool              `json:"failed,omitempty"`
	Output     string            `json:"output,omitempty"`
	SessionID  string            `json:"sessionId,omitempty"`
}

type PlanEventPayload struct {
	Entries          any    `json:"entries"`
	SessionID        string `json:"sessionId,omitempty"`
	AgentTimestampMs int64  `json:"agentTimestampMs,omitempty"`
	MsgSeq           int64  `json:"msgSeq,omitempty"`
}

type ToolCallEventPayload struct {
	ToolCall         map[string]any `json:"toolCall"`
	SessionID        string         `json:"sessionId,omitempty"`
	AgentTimestampMs int64          `json:"agentTimestampMs,omitempty"`
	MsgSeq           int64          `json:"msgSeq,omitempty"`
}

type ToolCallUpdateEventPayload struct {
	ToolCallUpdate   map[string]any `json:"toolCallUpdate"`
	SessionID        string         `json:"sessionId,omitempty"`
	AgentTimestampMs int64          `json:"agentTimestampMs,omitempty"`
	MsgSeq           int64          `json:"msgSeq,omitempty"`
}

type UsageEventPayload struct {
	ModelID   string         `json:"modelId,omitempty"`
	Seq       uint64         `json:"seq,omitempty"`
	UsageSeq  uint64         `json:"usageSeq,omitempty"`
	RuntimeID string         `json:"runtimeId,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
	MsgSeq    int64          `json:"msgSeq,omitempty"`
	Used      *int64         `json:"used,omitempty"`
	Size      int64          `json:"size,omitempty"`
	Cost      any            `json:"cost,omitempty"`
	Usage     map[string]any `json:"usage,omitempty"`
}

type LogEventPayload struct {
	Text      string `json:"text"`
	SessionID string `json:"sessionId,omitempty"`
}

type ModesUpdateEventPayload struct {
	Modes     any    `json:"modes,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	MsgSeq    int64  `json:"msgSeq,omitempty"`
}

type ConfigOptionsUpdateEventPayload struct {
	ConfigOptions any    `json:"configOptions,omitempty"`
	SessionID     string `json:"sessionId,omitempty"`
	MsgSeq        int64  `json:"msgSeq,omitempty"`
}

type SessionNotificationEventPayload struct {
	MsgSeq    int64          `json:"msgSeq,omitempty"`
	Method    string         `json:"method,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
}

type ParamsEventPayload struct {
	SessionID string         `json:"sessionId,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
}

type RuntimeParamsEventPayload struct {
	RuntimeID string         `json:"runtimeId,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
}

type BackgroundTasksEventPayload struct {
	Tasks     []any          `json:"tasks,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
	Update    map[string]any `json:"update,omitempty"`
}

type UpdateEventPayload struct {
	Update    map[string]any `json:"update,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
}

type GitHeadChangedParams struct {
	SessionID    string `json:"sessionId,omitempty"`
	Branch       string `json:"branch,omitempty"`
	IsWorktree   bool   `json:"isWorktree,omitempty"`
	MainRepo     string `json:"mainRepo,omitempty"`
	FilesChanged bool   `json:"filesChanged,omitempty"`
	Cwd          string `json:"cwd,omitempty"`
}

type YoloModeChangedParams struct {
	YoloMode       *bool  `json:"yoloMode,omitempty"`
	AutoMode       *bool  `json:"autoMode,omitempty"`
	PermissionMode string `json:"permissionMode,omitempty"`
	YoloModeSnake  *bool  `json:"yolo_mode,omitempty"`
	AutoModeSnake  *bool  `json:"auto_mode,omitempty"`
	PermModeSnake  string `json:"permission_mode,omitempty"`
}

type YoloModeChangedEventPayload struct {
	RuntimeID string                 `json:"runtimeId,omitempty"`
	SessionID string                 `json:"sessionId,omitempty"`
	Params    *YoloModeChangedParams `json:"params,omitempty"`
}

type McpServerStatusParams struct {
	SessionID string `json:"sessionId,omitempty"`
	Name      string `json:"name,omitempty"`
	Source    string `json:"source,omitempty"`
	Status    string `json:"status,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type McpServerStatusEventPayload struct {
	Params *McpServerStatusParams `json:"params,omitempty"`
}

type McpInitProgressParams struct {
	Total     int    `json:"total,omitempty"`
	Connected int    `json:"connected,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
}

type McpInitProgressEventPayload struct {
	Params *McpInitProgressParams `json:"params,omitempty"`
}

type McpElicitCompleteEventPayload struct {
	SessionID     string `json:"sessionId,omitempty"`
	ElicitationID string `json:"elicitationId"`
	ServerName    string `json:"serverName,omitempty"`
}

type SubscribersChangedEventPayload struct {
	Count int `json:"count,omitempty"`
}

type ResyncEventPayload struct {
	FromSeq uint64 `json:"fromSeq"`
}

type LiveGapEventPayload struct {
	HostID  string `json:"hostId,omitempty"`
	FromSeq uint64 `json:"fromSeq"`
	ToSeq   uint64 `json:"toSeq"`
}

type ScheduledTaskCreatedEventPayload struct {
	SessionID string         `json:"sessionId,omitempty"`
	Task      map[string]any `json:"task,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	RawParams map[string]any `json:"rawParams,omitempty"`
	RawTask   map[string]any `json:"rawTask,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}

type ScheduledTaskDeletedEventPayload struct {
	SessionID string         `json:"sessionId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	RawParams map[string]any `json:"rawParams,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}

type ExtNotificationEventPayload struct {
	Method    string         `json:"method,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
}

type ChunkEventPayload struct {
	HideFromScrollback bool   `json:"hideFromScrollback,omitempty"`
	DisplayText        string `json:"displayText,omitempty"`
	DisplayAsCron      bool   `json:"displayAsCron,omitempty"`
	ElapsedMs          int64  `json:"elapsedMs,omitempty"`
	Text               string `json:"text"`
	MessageID          string `json:"messageId,omitempty"`
	Ts                 int64  `json:"ts,omitempty"`
	TurnStartMs        int64  `json:"turnStartMs,omitempty"`
	StreamStartMs      int64  `json:"streamStartMs,omitempty"`
	AgentTimestampMs   int64  `json:"agentTimestampMs,omitempty"`
	MsgSeq             int64  `json:"msgSeq,omitempty"`
	EventID            string `json:"eventId,omitempty"`
	SessionID          string `json:"sessionId,omitempty"`
}

type UserChunkMeta struct {
	PromptID string `json:"promptId,omitempty"`
}

type UserChunkEventPayload struct {
	PromptID           string         `json:"promptId,omitempty"`
	ElapsedMs          int64          `json:"elapsedMs,omitempty"`
	Meta               *UserChunkMeta `json:"meta,omitempty"`
	Text               string         `json:"text"`
	IsShell            bool           `json:"isShell,omitempty"`
	HideFromScrollback bool           `json:"hideFromScrollback,omitempty"`
	DisplayText        string         `json:"displayText,omitempty"`
	DisplayAsCron      bool           `json:"displayAsCron,omitempty"`
	TurnStartMs        int64          `json:"turnStartMs,omitempty"`
	AgentTimestampMs   int64          `json:"agentTimestampMs,omitempty"`
	MsgSeq             int64          `json:"msgSeq,omitempty"`
	EventID            string         `json:"eventId,omitempty"`
	StreamStartMs      int64          `json:"streamStartMs,omitempty"`
	SessionID          string         `json:"sessionId,omitempty"`
}

type ImageEventPayload struct {
	SessionID        string    `json:"sessionId,omitempty"`
	Data             string    `json:"data"`
	MimeType         string    `json:"mimeType,omitempty"`
	Ts               int64     `json:"ts,omitempty"`
	AgentTimestampMs int64     `json:"agentTimestampMs,omitempty"`
	MsgSeq           int64     `json:"msgSeq,omitempty"`
	EventID          string    `json:"eventId,omitempty"`
	Role             ImageRole `json:"role,omitempty"`
}

type UserMessageEventPayload struct {
	Text           string `json:"text"`
	Ts             int64  `json:"ts,omitempty"`
	IsCron         bool   `json:"isCron,omitempty"`
	IsInterjection bool   `json:"isInterjection,omitempty"`
	IsShell        bool   `json:"isShell,omitempty"`
	MsgSeq         int64  `json:"msgSeq,omitempty"`
	SessionID      string `json:"sessionId,omitempty"`
	PromptID       string `json:"promptId,omitempty"`
}

type ThoughtEventPayload struct {
	Meta             any    `json:"meta,omitempty"`
	Text             string `json:"text"`
	ThoughtID        string `json:"thoughtId,omitempty"`
	ThoughtStartMs   int64  `json:"thoughtStartMs,omitempty"`
	ThoughtEndMs     int64  `json:"thoughtEndMs,omitempty"`
	TurnStartMs      int64  `json:"turnStartMs,omitempty"`
	StreamStartMs    int64  `json:"streamStartMs,omitempty"`
	AgentTimestampMs int64  `json:"agentTimestampMs,omitempty"`
	MsgSeq           int64  `json:"msgSeq,omitempty"`
	MsgSeqEnd        int64  `json:"msgSeqEnd,omitempty"`
	LiteOmitted      int64  `json:"liteOmitted,omitempty"`
	EventID          string `json:"eventId,omitempty"`
	SessionID        string `json:"sessionId,omitempty"`
}

type GenRateEventPayload struct {
	SessionID string   `json:"sessionId,omitempty"`
	Rate      *float64 `json:"rate,omitempty"`
	Active    *bool    `json:"active,omitempty"`
}

type BusyEventPayload struct {
	SessionID string `json:"sessionId,omitempty"`
}

type DoneEventPayload struct {
	PromptID   string `json:"promptId,omitempty"`
	PromptText string `json:"promptText,omitempty"`
	StopReason string `json:"stopReason,omitempty"`
	Meta       any    `json:"meta,omitempty"`
	SessionID  string `json:"sessionId,omitempty"`
}

type CancelledEventPayload struct {
	PromptID      string `json:"promptId,omitempty"`
	CancelTrigger string `json:"cancelTrigger,omitempty"`
	SessionID     string `json:"sessionId,omitempty"`
}

type TurnCompletedEventPayload struct {
	PromptID         string         `json:"promptId,omitempty"`
	PromptText       string         `json:"promptText,omitempty"`
	SessionID        string         `json:"sessionId,omitempty"`
	PredictionTurnID string         `json:"predictionTurnId,omitempty"`
	MsgSeq           int64          `json:"msgSeq,omitempty"`
	Update           map[string]any `json:"update,omitempty"`
	Meta             any            `json:"meta,omitempty"`
	StopReason       string         `json:"stopReason,omitempty"`
	AgentResult      string         `json:"agentResult,omitempty"`
	ElapsedMs        int64          `json:"elapsedMs,omitempty"`
	TurnStartedAt    int64          `json:"turnStartedAt,omitempty"`
	EndMs            int64          `json:"endMs,omitempty"`
}

type ErrorEventPayload struct {
	PromptID  string              `json:"promptId,omitempty"`
	Code      string              `json:"code,omitempty"`
	Meta      any                 `json:"meta,omitempty"`
	RuntimeID string              `json:"runtimeId,omitempty"`
	Message   string              `json:"message"`
	SessionID string              `json:"sessionId,omitempty"`
	Source    EventErrorSource    `json:"source,omitempty"`
	Action    EventRecoveryAction `json:"action,omitempty"`
}

type StatusEventPayload struct {
	Text      string              `json:"text"`
	Notice    bool                `json:"notice,omitempty"`
	Retrying  bool                `json:"retrying,omitempty"`
	SessionID string              `json:"sessionId,omitempty"`
	Action    EventRecoveryAction `json:"action,omitempty"`
}

type ClientRequestResolvedEventPayload struct {
	TimedOut        bool           `json:"timedOut,omitempty"`
	InteractionKind string         `json:"interactionKind,omitempty"`
	MsgSeq          int64          `json:"msgSeq,omitempty"`
	HostID          string         `json:"hostId,omitempty"`
	ReceivedAt      int64          `json:"receivedAt,omitempty"`
	RequestID       string         `json:"requestId"`
	SessionID       string         `json:"sessionId,omitempty"`
	Method          string         `json:"method,omitempty"`
	Cancelled       bool           `json:"cancelled,omitempty"`
	Error           string         `json:"error,omitempty"`
	Outcome         string         `json:"outcome,omitempty"`
	Result          map[string]any `json:"result,omitempty"`
}

type SessionLoadStartedEventPayload struct {
	SessionID string `json:"sessionId,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
}

type SessionLoadFinishedEventPayload struct {
	SessionID string `json:"sessionId,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	OK        *bool  `json:"ok,omitempty"`
}

type SessionInfoEventPayload struct {
	MsgSeq        int64  `json:"msgSeq,omitempty"`
	Title         string `json:"title,omitempty"`
	UpdatedAt     any    `json:"updatedAt,omitempty"`
	SessionID     string `json:"sessionId,omitempty"`
	TitleIsManual *bool  `json:"titleIsManual,omitempty"`
}

type ModelEventPayload struct {
	SessionID       string `json:"sessionId,omitempty"`
	ModelID         string `json:"modelId,omitempty"`
	ModelName       string `json:"modelName,omitempty"`
	ReasoningEffort string `json:"reasoningEffort,omitempty"`
}

type SessionRewoundParams struct {
	TargetPromptIndex *int `json:"targetPromptIndex,omitempty"`
}

type SessionRewoundEventPayload struct {
	SessionID         string                `json:"sessionId,omitempty"`
	TargetPromptIndex *int                  `json:"targetPromptIndex,omitempty"`
	Params            *SessionRewoundParams `json:"params,omitempty"`
}

type TrimmedEventPayload struct {
	SessionID  string          `json:"sessionId,omitempty"`
	Seq        uint64          `json:"seq,omitempty"`
	Activity   TrimmedActivity `json:"activity,omitempty"`
	ActivityID string          `json:"activityId,omitempty"`
	ToolKind   TrimmedToolKind `json:"toolKind,omitempty"`
}
