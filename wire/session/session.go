// Package session defines Capri's session contract for direct and
// relayed clients. Session IDs are opaque. Agents may provide extra fields.
package session

const (
	GitInfoPath = "/api/git-info"
	InfoPath    = "/api/session-info"
	DetailsPath = "/api/session/info"
	UsagePath   = "/api/session/usage"
	StatsPath   = "/api/session-stats"
	CompactPath = "/api/session/compact"
)

type ContentBlock map[string]any

type RuntimeInfo struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Available         bool            `json:"available"`
	CapabilityVersion int             `json:"capabilityVersion"`
	Capabilities      map[string]bool `json:"capabilities"`
	RunningSessions   int             `json:"runningSessions"`
}

type Info struct {
	RuntimeID   string       `json:"runtimeId,omitempty"`
	SessionID   string       `json:"sessionId"`
	Title       string       `json:"title,omitempty"`
	Cwd         string       `json:"cwd,omitempty"`
	UpdatedAt   string       `json:"updatedAt,omitempty"`
	State       SessionPhase `json:"state,omitempty"`
	Busy        bool         `json:"busy"`
	Model       *ModelInfo   `json:"model,omitempty"`
	ContextUsed int64        `json:"contextUsed,omitempty"`
	ContextSize int64        `json:"contextSize,omitempty"`
	GitBranch   string       `json:"gitBranch,omitempty"`
	GitWorktree bool         `json:"gitIsWorktree,omitempty"`
	GitMainRepo string       `json:"gitMainRepo,omitempty"`
	HostID      string       `json:"hostId"`
	HostName    string       `json:"hostName"`
	HomeDir     string       `json:"homeDir,omitempty"`
}

// ModelInfo — the active session's model (id, display name, reasoning
// effort, context window) from its SessionModelState catalog.
type ModelInfo struct {
	ModelID         string `json:"modelId"`
	Name            string `json:"name,omitempty"`
	ReasoningEffort string `json:"reasoningEffort,omitempty"`
	ContextWindow   int64  `json:"contextWindow,omitempty"`
}

// Stats summarizes one session. Durations are milliseconds.
type Stats struct {
	// UsageSeq is the last per-call usage event included in a stable snapshot.
	// Scoped to the current Host process and session. Nil means no delta boundary.
	UsageSeq            *uint64       `json:"usageSeq,omitempty"`
	ReasoningTokens     int64         `json:"reasoningTokens,omitempty"`
	UsageIsIncomplete   bool          `json:"usageIsIncomplete,omitempty"`
	Turns               int64         `json:"turns"`
	Steps               int64         `json:"steps"`
	LLMDurationMs       int64         `json:"llmDurationMs"`
	ToolDurationMs      int64         `json:"toolDurationMs,omitempty"`
	FirstTokenAvgMs     int64         `json:"firstTokenAvgMs,omitempty"`
	TokensPerSec        float64       `json:"tokensPerSec,omitempty"`
	CacheHitRate        float64       `json:"cacheHitRate"`
	InputTokens         int64         `json:"inputTokens"`
	OutputTokens        int64         `json:"outputTokens"`
	TotalTokens         int64         `json:"totalTokens"`
	CachedReadTokens    int64         `json:"cachedReadTokens"`
	ModelCalls          int64         `json:"modelCalls"`
	CacheCreationTokens int64         `json:"cacheCreationTokens,omitempty"`
	CostUSD             *float64      `json:"costUsd,omitempty"`
	CostEstimated       bool          `json:"costEstimated,omitempty"`
	Context             *ContextUsage `json:"context,omitempty"`
}

// A nil Used means the window is known but usage is pending after compaction.
type ContextUsage struct {
	Used *int64 `json:"used"`
	Size int64  `json:"size"`
}

// Tokens counts input including cache reads and writes. Reasoning is a
// subset of output. Neither should be added again to TotalTokens.
type Tokens struct {
	InputTokens         int64   `json:"inputTokens"`
	OutputTokens        int64   `json:"outputTokens"`
	TotalTokens         int64   `json:"totalTokens"`
	CachedReadTokens    int64   `json:"cachedReadTokens"`
	CacheCreationTokens int64   `json:"cacheCreationTokens"`
	ReasoningTokens     int64   `json:"reasoningTokens"`
	ModelCalls          int64   `json:"modelCalls"`
	Turns               int64   `json:"turns"`
	CacheHitRate        float64 `json:"cacheHitRate"`
}

// Usage is cumulative. One USD equals 10^10 ticks. Absent costs are unknown.
type Usage struct {
	CostIsPartial bool `json:"costIsPartial,omitempty"`
	Tokens
	APIDurationMs     int64            `json:"apiDurationMs,omitempty"`
	CostUSDTicks      *int64           `json:"costUsdTicks,omitempty"`
	CostEstimated     bool             `json:"costEstimated,omitempty"`
	UsageIsIncomplete bool             `json:"usageIsIncomplete,omitempty"`
	ReasoningOmitted  bool             `json:"reasoningOmitted,omitempty"`
	ModelUsage        map[string]Usage `json:"modelUsage,omitempty"`
}
