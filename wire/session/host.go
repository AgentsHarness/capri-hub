package session

// Event is the extensible browser envelope used by SSE and the Hub.
type Event map[string]any

// SessionConfig for session/new.
type SessionConfig struct {
	AgentPreset           string           `json:"agentPreset,omitempty"`
	RuntimeMode           *ModePatch       `json:"runtimeMode,omitempty"`
	RuntimeID             string           `json:"runtimeId,omitempty"`
	RuntimeContextWindow  uint64           `json:"runtimeContextWindow,omitempty"`
	RuntimeModel          string           `json:"runtimeModel,omitempty"`
	RuntimeEffort         string           `json:"runtimeEffort,omitempty"`
	RuntimeFast           *bool            `json:"runtimeFast,omitempty"`
	Cwd                   string           `json:"cwd"`
	AdditionalDirectories []string         `json:"additionalDirectories"`
	MCPServers            []map[string]any `json:"mcpServers"`
	// Meta carries client-supplied session seeds (e.g. the TUI's
	// yoloMode/autoMode permission flags) forwarded verbatim as the
	// session/new params `_meta`. Absent = current behavior exactly
	// (no `_meta` key on the wire).
	Meta map[string]any `json:"meta,omitempty"`
}

// RuntimeCatalog is the device's capability handshake on status, hello and runtimes.
type RuntimeCatalog struct {
	CapabilityVersion int                    `json:"capabilityVersion"`
	Workspace         *WorkspaceCapabilities `json:"workspace,omitempty"`
	Runtimes          []RuntimeInfo          `json:"runtimes,omitempty"`
	DefaultRuntimeID  string                 `json:"defaultRuntimeId,omitempty"`
}

// AgentDisplay contains only the presentation preferences exposed to the UI.
// The driver reads its own authentication and initialization metadata.
type AgentDisplay struct {
	Version           string `json:"version,omitempty"`
	ShowResolvedModel *bool  `json:"showResolvedModel,omitempty"`
}

// ReadySnapshot is shared by boot, session activation and reconnect. Drivers
// translate initialize metadata before publishing a snapshot.
type ReadySnapshot struct {
	HostID        string        `json:"hostId"`
	HostName      string        `json:"hostName"`
	SessionID     string        `json:"sessionId,omitempty"`
	Cwd           string        `json:"cwd,omitempty"`
	AgentDisplay  *AgentDisplay `json:"agentDisplay,omitempty"`
	Modes         any           `json:"modes,omitempty"`
	ConfigOptions any           `json:"configOptions,omitempty"`
	Models        any           `json:"models,omitempty"`
}

func (s ReadySnapshot) Event() Event {
	e := Event{"type": "ready", "hostId": s.HostID, "hostName": s.HostName}
	if s.SessionID != "" {
		e["sessionId"] = s.SessionID
	}
	if s.Cwd != "" {
		e["cwd"] = s.Cwd
	}
	if s.AgentDisplay != nil {
		e["agentDisplay"] = s.AgentDisplay
	}
	if s.Modes != nil {
		e["modes"] = s.Modes
	}
	if s.ConfigOptions != nil {
		e["configOptions"] = s.ConfigOptions
	}
	if s.Models != nil {
		e["models"] = s.Models
	}
	return e
}

// HostSnapshot is the public part shared by the HTTP status and SSE hello.
// Keep owner-only metadata on Status so it cannot enter the event stream.
type HostSnapshot struct {
	RuntimeCatalog
	ReadySnapshot
	Ready           bool              `json:"ready"`
	Busy            bool              `json:"busy"`
	Booting         bool              `json:"booting"`
	BootError       string            `json:"bootError,omitempty"`
	HomeDir         string            `json:"homeDir,omitempty"`
	PendingRequests []PendingReq      `json:"pendingRequests,omitempty"`
	Capabilities    ClientCaps        `json:"capabilities"`
	Roster          []SessionSnapshot `json:"roster,omitempty"`
	AgentStartedAt  int64             `json:"agentStartedAt,omitempty"`
	PermissionMode  string            `json:"permissionMode"`
}

// Status is the authenticated device snapshot. Busy aggregates all sessions.
type Status struct {
	HostSnapshot
	Mode        string `json:"mode,omitempty"`
	HubURL      string `json:"hubUrl,omitempty"`
	AuthMeta    any    `json:"authMeta,omitempty"`
	SessionMeta any    `json:"sessionMeta,omitempty"`
}

type HostHello struct {
	Type string `json:"type"`
	HostSnapshot
}

// Hello scopes busy to the announced session in the same atomic snapshot.
// A background turn's terminal event will never clear a different view.
func (s HostSnapshot) Hello() HostHello {
	s.Busy = false
	for _, row := range s.Roster {
		if row.SessionID == s.SessionID && s.SessionID != "" {
			s.Busy = row.Busy
			break
		}
	}
	return HostHello{Type: "hello", HostSnapshot: s}
}

type SessionPhase = string

//capri:enum SessionPhase
const (
	SessionIdle     = "idle"
	SessionActive   = "active"
	SessionAwaiting = "awaiting"
)

// SessionState is the host-side live state of one session in the roster.
// The dashboard classification (TUI: Working/Active · Awaiting input ·
// Idle) is derived from Busy + AwaitingInput, which the host tracks from
// in-flight turns and pending client requests.
type SessionState struct {
	RuntimeID  string `json:"runtimeId,omitempty"`
	SessionID  string `json:"sessionId"`
	Cwd        string `json:"cwd,omitempty"`
	Title      string `json:"title,omitempty"`
	UpdatedAt  string `json:"updatedAt,omitempty"`
	Busy       bool   `json:"busy"`
	StallID    string `json:"stallId,omitempty"`
	Compacting bool   `json:"compacting,omitempty"` // Manual operation, independent of prompt turns.
	// AwaitingInput: a permission / x.ai question is pending for this session.
	AwaitingInput   bool          `json:"awaitingInput"`
	LastActiveAt    int64         `json:"lastActiveAt,omitempty"`
	LastTurnAt      int64         `json:"lastTurnAt,omitempty"`
	LastTurnFailed  bool          `json:"lastTurnFailed,omitempty"`
	LastPromptID    string        `json:"lastPromptId,omitempty"`
	LastAction      string        `json:"lastAction,omitempty"`
	CreatedAt       int64         `json:"createdAt,omitempty"`
	Context         *ContextUsage `json:"context,omitempty"`
	CurrentModelID  string        `json:"currentModelId,omitempty"`
	ReasoningEffort string        `json:"reasoningEffort,omitempty"`
	RuntimeMode     *ModePatch    `json:"runtimeMode,omitempty"`
}

// SessionSnapshot carries a derived phase alongside the underlying flags.
type SessionSnapshot struct {
	SessionState
	Phase SessionPhase `json:"state"`
}

type SessionStateResponse struct {
	OK      bool            `json:"ok"`
	Session SessionSnapshot `json:"session"`
}

func (s SessionState) State() SessionPhase {
	if !s.Busy {
		return SessionIdle
	}
	if s.AwaitingInput {
		return SessionAwaiting
	}
	return SessionActive
}

func (s SessionState) Snapshot() SessionSnapshot {
	return SessionSnapshot{SessionState: s, Phase: s.State()}
}

// ClientCaps — intentionally no fs/terminal execution surface.
type ClientCaps struct {
	FS       FSCaps `json:"fs"`
	Terminal bool   `json:"terminal"`
}

type FSCaps struct {
	ReadTextFile  bool `json:"readTextFile"`
	WriteTextFile bool `json:"writeTextFile"`
}

type PendingReq struct {
	InteractionKind string `json:"interactionKind"`
	// PermissionMeta selects a permission card with provider-specific scopes.
	PermissionMeta bool `json:"permissionMeta,omitempty"`
	// Unix milliseconds. Zero on a typed request means no Host deadline.
	DeadlineAt int64          `json:"deadlineAt,omitempty"`
	RequestID  string         `json:"requestId"`
	Method     string         `json:"method,omitempty"`
	Params     map[string]any `json:"params,omitempty"`
	SessionID  string         `json:"sessionId"`
	// ReceivedAt: unix ms when the host took the request off the agent
	// pipe. The same stamp rides the live client_request broadcast and the
	// pendingRequests snapshot, so every tab / device / reconnect counts the
	// ask_user_question (and permission) budget from ONE origin instead of
	// from whenever it happened to first see the request.
	ReceivedAt int64 `json:"receivedAt"`
}

// Event preserves the same identity, timing and payload as the snapshot.
func (r PendingReq) Event() Event {
	e := Event{"type": "client_request", "sessionId": r.SessionID, "requestId": r.RequestID,
		"params": r.Params, "receivedAt": r.ReceivedAt,
		"interactionKind": r.InteractionKind, "deadlineAt": r.DeadlineAt}
	if r.Method != "" {
		e["method"] = r.Method
	}
	if r.PermissionMeta {
		e["permissionMeta"] = true
	}
	return e
}

type ListSessionsOpts struct {
	Cwd    string         `json:"cwd,omitempty"`
	Cursor string         `json:"cursor,omitempty"`
	Meta   map[string]any `json:"meta,omitempty"`
}

type PromptOpts struct {
	MessageID string         `json:"messageId,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}
