package session

import "encoding/json"

// Event is the extensible browser envelope used by SSE and the Hub.
type Event map[string]any

// SessionConfig for session/new.
type SessionConfig struct {
	RuntimeID             string           `json:"runtimeId,omitempty"`
	RuntimeContextWindow  uint64           `json:"runtimeContextWindow,omitempty"`
	RuntimeModel          string           `json:"runtimeModel,omitempty"`
	RuntimeEffort         string           `json:"runtimeEffort,omitempty"`
	Cwd                   string           `json:"cwd"`
	AdditionalDirectories []string         `json:"additionalDirectories"`
	MCPServers            []map[string]any `json:"mcpServers"`
	// Meta carries client-supplied session seeds (e.g. the TUI's
	// yoloMode/autoMode permission flags) forwarded verbatim as the
	// session/new params `_meta`. Absent = current behavior exactly
	// (no `_meta` key on the wire).
	Meta map[string]any `json:"meta,omitempty"`
}

// Status is a snapshot for GET /api/status and SSE hello.
type Status struct {
	Workspace        *WorkspaceCapabilities `json:"workspace,omitempty"`
	Runtimes         []RuntimeInfo          `json:"runtimes,omitempty"`
	DefaultRuntimeID string                 `json:"defaultRuntimeId,omitempty"`
	// Ready means at least one runtime is usable. Lazy drivers can be ready
	// before the first session starts a process.
	Ready     bool   `json:"ready"`
	Busy      bool   `json:"busy"`
	Booting   bool   `json:"booting"`
	SessionID string `json:"sessionId,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	HostID    string `json:"hostId"`
	HostName  string `json:"hostName"`
	// Mode 标明部署模式："local"（未配置 HUB_URL，浏览器直连本进程）或
	// "hub"（配置了 HUB_URL，本进程作为 hub 客户端中继，内嵌前端应跨源
	// 直连 hub）。由 server 层在 handleStatus 填充，bridge 自身不感知。
	Mode string `json:"mode,omitempty"`
	// HubURL 是 hub 模式的 hub 浏览器侧入口（前端跨源直连 /ws/fe 与
	// /api/* 用）。仅 Mode=="hub" 时非空。
	HubURL    string         `json:"hubUrl,omitempty"`
	HomeDir   string         `json:"homeDir,omitempty"`
	AgentInfo map[string]any `json:"agentInfo,omitempty"`
	// AgentCapabilities from the agent's initialize response (what the
	// agent declared, e.g. x.ai extension support).
	AgentCapabilities any `json:"agentCapabilities,omitempty"`
	// AuthMeta: the `_meta` from the authenticate response (AuthMeta:
	// email/auth_mode/team_id/team_name/is_zdr/team_role/
	// coding_data_retention_opt_out/show_resolved_model/gate/
	// subscription_tier), passthrough to clients. Nil when the agent
	// returned no `_meta` (absent key ≠ off).
	AuthMeta      any `json:"authMeta,omitempty"`
	Modes         any `json:"modes,omitempty"`
	ConfigOptions any `json:"configOptions,omitempty"`
	// SessionMeta: the `_meta` from the latest session/new | session/load |
	// session/resume response (agent → host), passthrough to clients. Nil
	// when the agent returned no `_meta`.
	SessionMeta any `json:"sessionMeta,omitempty"`
	// SessionModelState from the latest session/new or session/load.
	Models          any          `json:"models,omitempty"`
	BootError       string       `json:"bootError,omitempty"`
	PendingRequests []PendingReq `json:"pendingRequests,omitempty"`
	Capabilities    ClientCaps   `json:"capabilities"`
	// Live per-session states (dashboard active/idle/awaiting classification).
	Roster []SessionState `json:"roster,omitempty"`
	// AgentStartedAt (unix ms) stamps the current agent process spawn —
	// clients detect agent restarts by comparing it across hello events.
	AgentStartedAt int64 `json:"agentStartedAt,omitempty"`
	// PermissionMode is the host's process-global view of the agent's
	// canonical permission mode (ask / auto / always-approve). Always
	// present ("ask" = agent default): clients restore their permission
	// badge from this on connect instead of browser storage.
	PermissionMode string `json:"permissionMode"`
}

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
	Compacting bool   `json:"compacting,omitempty"` // Manual operation, independent of prompt turns.
	// AwaitingInput: a permission / x.ai question is pending for this session.
	AwaitingInput   bool          `json:"awaitingInput"`
	LastActiveAt    int64         `json:"lastActiveAt,omitempty"`
	CreatedAt       int64         `json:"createdAt,omitempty"`
	Context         *ContextUsage `json:"context,omitempty"`
	ReasoningEffort string        `json:"reasoningEffort,omitempty"`
}

// State returns the dashboard classification: "active" (turn in flight),
// "awaiting" (turn in flight + waiting on user input), else "idle".
func (s SessionState) State() string {
	if s.Busy {
		if s.AwaitingInput {
			return "awaiting"
		}
		return "active"
	}
	return "idle"
}

// MarshalJSON — expose both the flat fields and the derived state so
// clients (and the /api/sessions enrichment) get `status.state` for free.
func (s SessionState) MarshalJSON() ([]byte, error) {
	type alias SessionState
	return json.Marshal(struct {
		alias
		State string `json:"state"`
	}{alias(s), s.State()})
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
	InteractionKind string `json:"interactionKind,omitempty"`
	// PermissionMeta selects the rich scope card and its pre-v10 response path.
	PermissionMeta bool `json:"permissionMeta,omitempty"`
	// Unix milliseconds. Zero on a typed request means no Host deadline.
	DeadlineAt int64          `json:"deadlineAt,omitempty"`
	RequestID  string         `json:"requestId"`
	Method     string         `json:"method"`
	Params     map[string]any `json:"params,omitempty"`
	// SessionID: owning session (multi-session clients filter pending on
	// switch/resume; absent on very old hosts).
	SessionID string `json:"sessionId,omitempty"`
	// ReceivedAt: unix ms when the host took the request off the agent
	// pipe. The same stamp rides the live client_request broadcast and the
	// pendingRequests snapshot, so every tab / device / reconnect counts the
	// ask_user_question (and permission) budget from ONE origin instead of
	// from whenever it happened to first see the request.
	ReceivedAt int64 `json:"receivedAt,omitempty"`
}

// Event preserves the same identity, timing and payload as the snapshot.
func (r PendingReq) Event() Event {
	e := Event{"type": "client_request", "sessionId": r.SessionID, "requestId": r.RequestID,
		"method": r.Method, "params": r.Params, "receivedAt": r.ReceivedAt,
		"interactionKind": r.InteractionKind, "deadlineAt": r.DeadlineAt}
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
