package session

// Capability keys are additive. An absent key means the client must not
// assume support. The wire map stays open for agent-specific extensions.
const (
	Images               = "images"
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
const CapabilityVersion = 1

type ModelCatalog struct {
	CurrentModelID  string         `json:"currentModelId"`
	ReasoningEffort string         `json:"reasoningEffort"`
	AvailableModels []CatalogModel `json:"availableModels"`
}

type CatalogModel struct {
	ModelID           string   `json:"modelId"`
	Name              string   `json:"name"`
	ContextWindow     int64    `json:"contextWindow,omitempty"`
	SupportsReasoning *bool    `json:"supportsReasoning,omitempty"`
	ReasoningEfforts  []string `json:"reasoningEfforts,omitempty"`
}
