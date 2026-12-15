package session

// GuestInputKind is a closed vocabulary. Only the category, count and oldest
// timestamp may cross the guest boundary. Native prompts stay on the Host.
type GuestInputKind = string

//capri:enum GuestInputKind
const (
	GuestPermission  = "permission"
	GuestSelect      = "select"
	GuestQuestion    = "question"
	GuestQuestions   = "questions"
	GuestInput       = "input"
	GuestEditor      = "editor"
	GuestPlan        = "plan"
	GuestFolderTrust = "folder_trust"
	GuestDiffReview  = "diff_review"
	GuestMCPElicit   = "mcp_elicit"
	GuestOther       = "other"
)

func (r PendingReq) GuestKind() GuestInputKind {
	switch r.InteractionKind {
	case GuestPermission, GuestSelect, GuestQuestion, GuestQuestions, GuestInput, GuestEditor,
		GuestPlan, GuestFolderTrust, GuestDiffReview, GuestMCPElicit:
		return r.InteractionKind
	default:
		return GuestOther
	}
}

type GuestPendingInput struct {
	Kind       GuestInputKind `json:"kind"`
	Count      int            `json:"count"`
	ReceivedAt int64          `json:"receivedAt,omitempty"`
}

type GuestSessionState struct {
	SessionState  SessionPhase       `json:"sessionState"`
	Busy          bool               `json:"busy"`
	AwaitingInput bool               `json:"awaitingInput"`
	PendingInput  *GuestPendingInput `json:"pendingInput,omitempty"`
}

// A guest sees only the selected runtime and its granted read operations.
type GuestRuntimeInfo struct {
	Name              string          `json:"name"`
	ID                string          `json:"id"`
	Available         bool            `json:"available"`
	CapabilityVersion int             `json:"capabilityVersion"`
	Capabilities      map[string]bool `json:"capabilities"`
}

// Keep this projection independent of HostSnapshot. New owner fields must
// never become guest-visible just because the device started sending them.
type GuestStatus struct {
	GuestSessionState
	CapabilityVersion int                `json:"capabilityVersion"`
	HostID            string             `json:"hostId"`
	HostName          string             `json:"hostName"`
	HomeDir           string             `json:"homeDir,omitempty"`
	Ready             bool               `json:"ready"`
	Booting           bool               `json:"booting"`
	SessionID         string             `json:"sessionId,omitempty"`
	Cwd               string             `json:"cwd,omitempty"`
	RuntimeID         string             `json:"runtimeId,omitempty"`
	Runtimes          []GuestRuntimeInfo `json:"runtimes,omitempty"`
	Models            any                `json:"models,omitempty"`
	Modes             any                `json:"modes,omitempty"`
	ConfigOptions     any                `json:"configOptions,omitempty"`
	AgentStartedAt    int64              `json:"agentStartedAt,omitempty"`
	PermissionMode    string             `json:"permissionMode,omitempty"`
}
