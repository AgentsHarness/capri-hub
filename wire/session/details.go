//capri:module details
package session

// Details is the session/info snapshot shared by /session-info and /context.
// Richer agents populate optional model fingerprint, display name, and
// itemized context category breakdowns.
type Details struct {
	SessionID            string         `json:"sessionId"`
	RuntimeID            string         `json:"runtimeId"`
	Cwd                  string         `json:"cwd"`
	Model                string         `json:"model,omitempty"`
	ModelDisplayName     string         `json:"modelDisplayName,omitempty"`
	ResolvedModelID      string         `json:"resolvedModelId,omitempty"`
	ModelFingerprint     string         `json:"modelFingerprint,omitempty"`
	ShowModelFingerprint *bool          `json:"showModelFingerprint,omitempty"`
	ReasoningEffort      string         `json:"reasoningEffort,omitempty"`
	APIBackend           string         `json:"apiBackend,omitempty"`
	ConversationID       string         `json:"conversationId,omitempty"`
	AgentName            string         `json:"agentName,omitempty"`
	Turns                int64          `json:"turns"`
	TurnIndex            *int64         `json:"turnIndex,omitempty"`
	Context              *ContextDetail `json:"context,omitempty"`
}

type ContextCategory struct {
	Label  string `json:"label"`
	Tokens int64  `json:"tokens"`
	Detail string `json:"detail,omitempty"`
}

type ContextDetail struct {
	UsagePending                *bool             `json:"usagePending,omitempty"`
	AggregateOnly               *bool             `json:"aggregateOnly,omitempty"`
	Used                        *int64            `json:"used"`
	Total                       int64             `json:"total"`
	SystemPromptTokens          *int64            `json:"systemPromptTokens,omitempty"`
	ToolDefinitionsCount        *int64            `json:"toolDefinitionsCount,omitempty"`
	ToolDefinitionsTokens       *int64            `json:"toolDefinitionsTokens,omitempty"`
	FreeTokens                  *int64            `json:"freeTokens,omitempty"`
	UsagePct                    *float64          `json:"usagePct,omitempty"`
	TurnCount                   int64             `json:"turnCount"`
	ToolCallCount               int64             `json:"toolCallCount"`
	MessageCount                *int64            `json:"messageCount,omitempty"`
	MessageTokens               *int64            `json:"messageTokens,omitempty"`
	CompactionCount             *int64            `json:"compactionCount,omitempty"`
	AutoCompactThresholdPercent *float64          `json:"autoCompactThresholdPercent,omitempty"`
	UsageCategories             []ContextCategory `json:"usageCategories,omitempty"`
}
