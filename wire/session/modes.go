package session

const (
	RuntimeModesPath   = "/api/runtime-modes"
	SetRuntimeModePath = "/api/session/set-mode"
	DSHSkillsPath      = "/api/extensions/dsh/skills/list"
	DSHTeamPath        = "/api/extensions/dsh/team"
	DSHTeamUpdatePath  = "/api/extensions/dsh/team/update"
)

//capri:capability
const (
	SessionModes      = "sessionModes"
	NativeGoalCommand = "nativeGoalCommand"
	AgentPresets      = "agentPresets"
	AgentPresetSwitch = "agentPresetSwitch"
	DSHSkills         = "dsh.skills"
	DSHTeam           = "dsh.team"
	DSHTeamManage     = "dsh.team.manage"
)

// Permissions are opaque provider presets. A nil Plan means no plan control.
type ModeOption struct {
	Value        string `json:"value"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Unrestricted bool   `json:"unrestricted,omitempty"`
	DuringTurn   bool   `json:"duringTurn,omitempty"`
}

type AgentPresetOption struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitempty"`
	Description  string `json:"description,omitempty"`
	Color        string `json:"color,omitempty"`
	SupportsPlan bool   `json:"supportsPlan"`
	DuringTurn   bool   `json:"duringTurn,omitempty"`
}

type RuntimeModes struct {
	Deferred     bool                `json:"deferred,omitempty"`
	Permission   string              `json:"permission"`
	Options      []ModeOption        `json:"options"`
	Plan         *bool               `json:"plan,omitempty"`
	AgentPreset  string              `json:"agentPreset,omitempty"`
	AgentPresets []AgentPresetOption `json:"agentPresets,omitempty"`
}

type ModePatch struct {
	Permission  string `json:"permission,omitempty"`
	Plan        *bool  `json:"plan,omitempty"`
	AgentPreset string `json:"agentPreset,omitempty"`
}

type RuntimeModesRequest struct {
	RuntimeID string `json:"runtimeId"`
	SessionID string `json:"sessionId,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
}

type SetRuntimeModeRequest struct {
	RuntimeID string `json:"runtimeId"`
	SessionID string `json:"sessionId"`
	ModePatch
}

// DSH owns the team board and checks each task revision on mutation.
type DSHTeamState struct {
	Enabled bool          `json:"enabled"`
	Tasks   []DSHTeamTask `json:"tasks"`
}

type DSHTeamTask struct {
	ID                 string   `json:"id"`
	Revision           int64    `json:"revision"`
	Subject            string   `json:"subject"`
	Description        string   `json:"description"`
	Status             string   `json:"status"`
	BlockedBy          []string `json:"blockedBy"`
	OwnerName          string   `json:"ownerName,omitempty"`
	Ready              bool     `json:"ready"`
	WriteScopes        []string `json:"writeScopes,omitempty"`
	WriteScopeWarnings []string `json:"writeScopeWarnings,omitempty"`
}

type DSHTeamChange struct {
	Action           string    `json:"action"`
	TaskID           string    `json:"taskId,omitempty"`
	ExpectedRevision int64     `json:"expectedRevision,omitempty"`
	Subject          string    `json:"subject,omitempty"`
	Description      string    `json:"description,omitempty"`
	BlockedBy        *[]string `json:"blockedBy,omitempty"`
	WriteScopes      *[]string `json:"writeScopes,omitempty"`
}
