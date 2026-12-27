package session

// Capability keys are additive. An absent key means the client must not
// assume support. The wire map stays open for agent-specific extensions.
// Mark exported capability groups for the TypeScript generator.
//
//capri:capability
const (
	Compact       = "compact"
	CompactNoArgs = "compactNoArgs"
)

//capri:capability
const (
	ModelCatalogCap   = "modelCatalog"
	ModelPreference   = "modelPreference"
	ModelSwitch       = "modelSwitch"
	ReasoningEffort   = "reasoningEffort"
	ModelPreview      = "modelPreview"
	DeferModelPreview = "deferModelPreview"
	// A restored catalog may remap a model ID and omit its saved effort.
	RestoreSavedEffort = "restoreSavedEffort"
)

//capri:capability
const (
	Commands = "commands"
	// Reserve client-side prompt actions even when the command catalog
	// offers a colliding command and the client lacks the action grant.
	ReservedPromptCommands = "reservedPromptCommands"
	// Skill invocation format modifiers for catalog.skills runtimes.
	SkillBlockInput  = "skillBlockInput"
	SkillColonPrefix = "skillColonPrefix"
)

//capri:capability
const (
	SessionArchive  = "sessionArchive"
	SessionInfo     = "sessionInfo"
	SessionStats    = "sessionStats"
	SessionUsage    = "sessionUsage"
	ContextUsageCap = "contextUsage"
)

//capri:capability
const (
	InteractiveQuestions = "interactiveQuestions"
	ClientResponseCap    = "clientResponse"
)

//capri:capability
const (
	Images                  = "images"
	Permissions             = "permissions"
	InputPrediction         = "inputPrediction"
	SubagentMessageTextOnly = "subagentMessageTextOnly"
	ProcessSharedMode       = "processSharedMode"
	DeviceAgentDisplay      = "deviceAgentDisplay"
	CatalogRuntimeScoped    = "catalogRuntimeScoped"
	CatalogWorkspaceWrite   = "catalogWorkspaceWrite"
)

// CapabilityVersion is the Host session protocol level, independent of the
// transport frame version. Version 13 unifies runtime inventories under
// /api/session/catalog/* with typed payloads, removes legacy duplicate session
// endpoints and orphaned provider actions, and moves client UI traits onto
// explicit capabilities.
const CapabilityVersion = 13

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
	Deferred        bool           `json:"deferred,omitempty"`
	SupportsImages  *bool          `json:"supportsImages,omitempty"`
	CurrentModelID  string         `json:"currentModelId"`
	ReasoningEffort string         `json:"reasoningEffort"`
	Fast            bool           `json:"fast,omitempty"`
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
	SupportsFast           bool           `json:"supportsFast,omitempty"`
	ReasoningEfforts       []string       `json:"reasoningEfforts,omitempty"`
}

// EffortOptions adds provider labels and aliases to the canonical values
// listed in ReasoningEfforts.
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
