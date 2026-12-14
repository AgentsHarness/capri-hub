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
	ClientResponseCap    = "clientResponse"
	SessionInfo          = "sessionInfo"
	SessionStats         = "sessionStats"
	SessionUsage         = "sessionUsage"
	Billing              = "billing"
	ContextUsageCap      = "contextUsage"
	Compact              = "compact"
	Commands             = "commands"
	GrokExtensions       = "grokExtensions"
)

// Version 1 makes Compact authoritative on every runtime in the catalog.
// Version 2 adds authoritative modelCatalog, modelPreview, modelSwitch,
// reasoningEffort and modelPreference. A session catalog can narrow them.
// Version 3 makes commands and grokExtensions authoritative independently.
// Version 4 covers sessionInfo, sessionStats, contextUsage, sessionUsage and
// provider billing. Billing always requires an explicit opt-in.
// Version 5 covers the independent branch, rewind and worktreeResume keys.
// Version 6 covers busy prompt behavior, queue ownership and each queue action.
// Version 7 covers scoped interaction responses, independently of whether
// a runtime installs a tool-approval policy or offers a permission mode.
// Version 8 independently negotiates activity sources and controls.
// Version 9 negotiates named provider reads and mutations, native goal
// controls, shell, literal slash quoting and image handshake requirements.
const CapabilityVersion = 9

// Command describes a single native slash token. Execution always uses the
// session prompt channel. Provider paths, scripts and settings stay private.
type Command struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Source        string   `json:"source,omitempty"`
	ID            string   `json:"id,omitempty"`
	Aliases       []string `json:"aliases,omitempty"`
	ArgHint       string   `json:"argHint,omitempty"`
	Invocation    string   `json:"invocation,omitempty"`
	QualifiedName string   `json:"qualifiedName,omitempty"`
	Scope         string   `json:"scope,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
}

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
