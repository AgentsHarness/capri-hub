//capri:module extensions
package session

// Shared tool, interaction, model-catalog, and provider extension DTOs
// exported to acp-fe/src/api/types/session.extensions.generated.ts.

type AskUserQuestionMode = string

//capri:enum AskUserQuestionMode
const (
	AskQuestionModeDefault = "default"
	AskQuestionModePlan    = "plan"
)

type ToolCall struct {
	ToolCallID string         `json:"toolCallId,omitempty"`
	Title      string         `json:"title,omitempty"`
	Kind       string         `json:"kind,omitempty"`
	Status     string         `json:"status,omitempty"`
	ToolFormat string         `json:"toolFormat,omitempty"`
	MediaMime  string         `json:"mediaMime,omitempty"`
	TaskFold   bool           `json:"taskFold,omitempty"`
	RawInput   map[string]any `json:"rawInput,omitempty"`
	RawOutput  any            `json:"rawOutput,omitempty"`
	Content    any            `json:"content,omitempty"`
	Locations  any            `json:"locations,omitempty"`
}

type BashCommandScope struct {
	CommandParts []string `json:"commandParts"`
	IsGlob       bool     `json:"isGlob"`
}

type AskQuestionOption struct {
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Preview     string `json:"preview,omitempty"`
	ID          string `json:"id,omitempty"`
}

type AskQuestion struct {
	ID          string              `json:"id,omitempty"`
	Question    string              `json:"question"`
	Options     []AskQuestionOption `json:"options"`
	MultiSelect bool                `json:"multiSelect,omitempty"`
}

type AskUserQuestionReq struct {
	SessionID  string              `json:"sessionId,omitempty"`
	ToolCallID string              `json:"toolCallId,omitempty"`
	Mode       AskUserQuestionMode `json:"mode,omitempty"`
	Questions  []AskQuestion       `json:"questions"`
}

type ExitPlanModeReq struct {
	SessionID   string `json:"sessionId,omitempty"`
	ToolCallID  string `json:"toolCallId,omitempty"`
	PlanContent string `json:"planContent,omitempty"`
}

type PersonaIO struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	Description string `json:"description,omitempty"`
}

type PersonaRow struct {
	Name                  string      `json:"name"`
	Description           string      `json:"description,omitempty"`
	Instructions          string      `json:"instructions,omitempty"`
	InstructionsFile      string      `json:"instructionsFile,omitempty"`
	Scope                 string      `json:"scope"`
	Path                  string      `json:"path,omitempty"`
	Deletable             bool        `json:"deletable"`
	Model                 string      `json:"model,omitempty"`
	ReasoningEffort       string      `json:"reasoningEffort,omitempty"`
	DefaultIsolation      string      `json:"defaultIsolation,omitempty"`
	Inputs                []PersonaIO `json:"inputs"`
	Outputs               []PersonaIO `json:"outputs"`
	HasInputs             bool        `json:"hasInputs"`
	HasOutputs            bool        `json:"hasOutputs"`
	InstructionsTruncated bool        `json:"instructionsTruncated,omitempty"`
}

type ExtensionSkill struct {
	Name    string `json:"name"`
	Scope   string `json:"scope,omitempty"`
	Path    string `json:"path,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
}

type CustomModelFilters struct {
	Hidden   []string `json:"hidden"`
	Disabled []string `json:"disabled"`
}

type ReasoningEffortOption struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Value   string `json:"value"`
	Default bool   `json:"default,omitempty"`
}

type ModelOption struct {
	ModelID                 string                  `json:"modelId"`
	SupportsFast            bool                    `json:"supportsFast,omitempty"`
	Fast                    bool                    `json:"fast,omitempty"`
	Available               *bool                   `json:"available,omitempty"`
	SupportsImages          *bool                   `json:"supportsImages,omitempty"`
	Name                    string                  `json:"name,omitempty"`
	Description             string                  `json:"description,omitempty"`
	AgentType               string                  `json:"agentType,omitempty"`
	BaseURL                 string                  `json:"baseUrl,omitempty"`
	ReasoningEffort         string                  `json:"reasoningEffort,omitempty"`
	SupportsReasoningEffort *bool                   `json:"supportsReasoningEffort,omitempty"`
	ReasoningEfforts        []ReasoningEffortOption `json:"reasoningEfforts,omitempty"`
	ContextWindow           int64                   `json:"contextWindow,omitempty"`
	ContextWindows          []int64                 `json:"contextWindows,omitempty"`
	ContextWindowSelection  int64                   `json:"contextWindowSelection,omitempty"`
}
