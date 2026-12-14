package session

// Capability keys are additive. An absent key means the client must not
// assume support. The wire map stays open for agent-specific extensions.
const (
	Images               = "images"
	ModelCatalogCap      = "modelCatalog"
	ModelPreference      = "modelPreference"
	ModelSwitch          = "modelSwitch"
	ReasoningEffort      = "reasoningEffort"
	ModelPreview         = "modelPreview"
	Steer                = "steer"
	FollowUp             = "followUp"
	InteractiveQuestions = "interactiveQuestions"
	Permissions          = "permissions"
	SessionInfo          = "sessionInfo"
	SessionStats         = "sessionStats"
	SessionUsage         = "sessionUsage"
	ContextUsageCap      = "contextUsage"
	Compact              = "compact"
)

// Version 1 makes Compact authoritative on every runtime in the catalog.
// Version 2 adds authoritative modelCatalog, modelPreview, modelSwitch,
// reasoningEffort and modelPreference. A session catalog can narrow them.
const CapabilityVersion = 2

type ModelCatalog struct {
	SupportsImages  *bool          `json:"supportsImages,omitempty"`
	CurrentModelID  string         `json:"currentModelId"`
	ReasoningEffort string         `json:"reasoningEffort"`
	AvailableModels []CatalogModel `json:"availableModels"`
}

type CatalogModel struct {
	ModelID                string         `json:"modelId"`
	Name                   string         `json:"name"`
	Available              *bool          `json:"available,omitempty"`
	SupportsImages         *bool          `json:"supportsImages,omitempty"`
	Description            string         `json:"description,omitempty"`
	AgentType              string         `json:"agentType,omitempty"`
	ContextWindows         []int64        `json:"contextWindows,omitempty"`
	ContextWindowSelection int64          `json:"contextWindowSelection,omitempty"`
	DefaultEffort          string         `json:"defaultEffort,omitempty"`
	EffortOptions          []EffortOption `json:"effortOptions,omitempty"`
	ContextWindow          int64          `json:"contextWindow,omitempty"`
	SupportsReasoning      *bool          `json:"supportsReasoning,omitempty"`
	ReasoningEfforts       []string       `json:"reasoningEfforts,omitempty"`
}

// EffortOptions preserves provider labels and aliases. ReasoningEfforts
// remains the list of canonical wire values for older clients.
type EffortOption struct {
	ID      string `json:"id,omitempty"`
	Value   string `json:"value"`
	Label   string `json:"label,omitempty"`
	Default bool   `json:"default,omitempty"`
}

type ModelResult struct {
	Models  *ModelCatalog `json:"models,omitempty"`
	Warning string        `json:"warning,omitempty"`
}
