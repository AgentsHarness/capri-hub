package session

// Capability keys are additive. An absent key means the client must not
// assume support. The wire map stays open for agent-specific extensions.
// Mark each capability group with the first authoritative catalog version
// for ./gen. Version zero denotes legacy or opt-out flags.
//
//capri:since 1
const Compact = "compact"

//capri:since 2
const (
	ModelCatalogCap = "modelCatalog"
	ModelPreference = "modelPreference"
	ModelSwitch     = "modelSwitch"
	ReasoningEffort = "reasoningEffort"
	ModelPreview    = "modelPreview"
)

//capri:since 3
const (
	Commands       = "commands"
	GrokExtensions = "grokExtensions"
)

//capri:since 4
const (
	SessionInfo     = "sessionInfo"
	SessionStats    = "sessionStats"
	SessionUsage    = "sessionUsage"
	Billing         = "billing"
	ContextUsageCap = "contextUsage"
)

//capri:since 7
const (
	InteractiveQuestions = "interactiveQuestions"
	ClientResponseCap    = "clientResponse"
)

//capri:since 9
const (
	Images      = "images"
	Permissions = "permissions"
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
// Version 10 accepts all interaction replies at RespondPath and exposes
// provider-owned actions under /api/extensions/{provider}/.
const CapabilityVersion = 10

// Keep these cutovers stable as subsequent catalogs add capabilities.
const (
	UnifiedResponseVersion = 10
	ProviderPathsVersion   = 10
)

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
