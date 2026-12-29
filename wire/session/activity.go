package session

const (
	ActivityPath           = "/api/session/activity"
	SubagentCancelPath     = "/api/subagent-cancel"
	SubagentMessagePath    = "/api/subagent/message"
	TaskKillPath           = "/api/task-kill"
	TaskOutputPath         = "/api/task-output"
	TerminalBackgroundPath = "/api/terminal/background"
)

//capri:capability
const (
	TaskList           = "taskList"
	SubagentList       = "subagentList"
	TaskProbe          = "taskProbe"
	TaskOutput         = "taskOutput"
	TaskOutputLiveOnly = "taskOutputLiveOnly"
	LiveTaskCensus     = "liveTaskCensus"
	TaskKill           = "taskKill"
	TerminalBackground = "terminalBackground"
	SubagentCancel     = "subagentCancel"
	SubagentMessage    = "subagentMessage"
	SubagentReuse      = "subagentReuse"
)

// A UI stop can notify the agent. Teardown is silent.
type TaskKillSource = string

//capri:enum TaskKillSource
const (
	TaskKillClientUI = "clientUi"
	TaskKillTeardown = "teardown"
)

type TaskKillOutcome = string

//capri:enum TaskKillOutcome
const (
	TaskKilled        = "killed"
	TaskAlreadyExited = "already_exited"
	TaskNotFound      = "not_found"
)

type ActivityState = string

//capri:enum ActivityState
const (
	ActivityOK          = "ok"
	ActivityUnsupported = "unsupported"
	ActivityFailed      = "failed"
)

type ActivityRequest struct {
	Target
	RuntimeID  string         `json:"runtimeId,omitempty"`
	TaskID     string         `json:"taskId,omitempty"`
	TerminalID string         `json:"terminalId,omitempty"`
	SubagentID string         `json:"subagentId,omitempty"`
	Source     TaskKillSource `json:"source,omitempty"`
	Text       string         `json:"text,omitempty"`
	SubagentMessagePayload
}

// SubagentMessagePayload is embedded so its JSON fields stay at the top
// level. AgentAddress and Content take precedence over SubagentID and Text.
type SubagentMessagePayload struct {
	AgentAddress string `json:"agentAddress,omitempty"`
	Queue        bool   `json:"queue,omitempty"`
	Content      []any  `json:"content,omitempty"`
}

// Only an ok, complete pair of registry and probe can attribute detached
// tasks. A missing detached list is unknown. An empty array clears the hint.
type Activity struct {
	SessionID string                           `json:"sessionId"`
	RuntimeID string                           `json:"runtimeId"`
	Tasks     ActivitySource[ActivityTask]     `json:"tasks"`
	Subagents ActivitySource[ActivitySubagent] `json:"subagents"`
	Probe     ActivitySource[ActivityProcess]  `json:"probe"`
	Detached  *[]ActivityProcess               `json:"detached,omitempty"`
}

type ActivitySource[T any] struct {
	State    ActivityState `json:"state"`
	At       int64         `json:"at"` // Unix milliseconds at completion
	Complete bool          `json:"complete"`
	Reason   string        `json:"reason,omitempty"` // timeout or unavailable
	Items    []T           `json:"items"`
}

type ActivityTask struct {
	TaskID      string `json:"taskId"`
	ToolCallID  string `json:"toolCallId,omitempty"`
	SessionID   string `json:"sessionId"`
	Command     string `json:"command,omitempty"`
	Description string `json:"description,omitempty"`
	Running     bool   `json:"running"`
	Failed      bool   `json:"failed,omitempty"`
}

type TaskKillResult struct {
	TaskID  string          `json:"taskId"`
	Outcome TaskKillOutcome `json:"outcome"`
}

func (r TaskKillResult) ValidFor(taskID string) bool {
	return taskID != "" && r.TaskID == taskID &&
		(r.Outcome == TaskKilled || r.Outcome == TaskAlreadyExited || r.Outcome == TaskNotFound)
}

type ActivityProcess struct {
	TaskID             string `json:"taskId"`
	Command            string `json:"command,omitempty"`
	Description        string `json:"description,omitempty"`
	MonitorDescription string `json:"monitorDescription,omitempty"`
	PID                int    `json:"pid,omitempty"`
}

type ActivitySubagent struct {
	SubagentID          string   `json:"subagentId"`
	CanMessage          *bool    `json:"canMessage,omitempty"`
	ParentSessionID     string   `json:"parentSessionId"`
	ChildSessionID      string   `json:"childSessionId,omitempty"`
	SubagentType        string   `json:"subagentType,omitempty"`
	Description         string   `json:"description,omitempty"`
	TaskPreview         string   `json:"taskPreview,omitempty"`
	StartedAtEpochMs    int64    `json:"startedAtEpochMs,omitempty"`
	DurationMs          *int64   `json:"durationMs,omitempty"`
	TurnCount           *int     `json:"turnCount,omitempty"`
	ToolCallCount       *int     `json:"toolCallCount,omitempty"`
	TokensUsed          *int     `json:"tokensUsed,omitempty"`
	ContextWindowTokens *int     `json:"contextWindowTokens,omitempty"`
	ContextUsagePct     *float64 `json:"contextUsagePct,omitempty"`
	ToolsUsed           []string `json:"toolsUsed,omitempty"`
	ErrorCount          *int     `json:"errorCount,omitempty"`
}

type TaskLog struct {
	TaskID      string `json:"taskId"`
	Command     string `json:"command,omitempty"`
	Description string `json:"description,omitempty"`
	OutputFile  string `json:"outputFile,omitempty"`
	Output      string `json:"output,omitempty"`
	Completed   bool   `json:"completed,omitempty"`
	Running     bool   `json:"running,omitempty"`
	// PID of the process holding the log open — set only while Running
	// and only when lsof is available (see probeOpenLogs).
	PID       int  `json:"pid,omitempty"`
	Failed    bool `json:"failed,omitempty"`
	Truncated bool `json:"truncated,omitempty"`
}
