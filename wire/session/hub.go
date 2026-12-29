//capri:module hub
package session

// Hub-level registry, guest-token, subscriber, relay-stats, overview, and
// shared browser-preference wire contracts shared by capri-hub and capri-fe.

type HostInfo struct {
	UpgradeRequired bool   `json:"upgradeRequired,omitempty"`
	HostID          string `json:"hostId"`
	HostName        string `json:"hostName"`
	OwnerID         string `json:"ownerId,omitempty"`
	Online          bool   `json:"online"`
	Ready           *bool  `json:"ready,omitempty"`
	Busy            bool   `json:"busy,omitempty"`
	Booting         bool   `json:"booting,omitempty"`
	PendingCount    int    `json:"pendingCount,omitempty"`
	Local           bool   `json:"local,omitempty"`
	Version         string `json:"version,omitempty"`
	LastSeenAgeMs   *int64 `json:"lastSeenAgeMs,omitempty"`
	LastSeen        string `json:"lastSeen,omitempty"`
	Port            int    `json:"port,omitempty"`
}

type HostSessionPhase = string

//capri:enum HostSessionPhase
const (
	HostSessionApproval   = "approval"
	HostSessionQuestion   = "question"
	HostSessionRunning    = "running"
	HostSessionCompacting = "compacting"
	HostSessionFailed     = "failed"
	HostSessionFinished   = "finished"
)

type HostSession struct {
	Action    string           `json:"action,omitempty"`
	SessionID string           `json:"sessionId"`
	RuntimeID string           `json:"runtimeId"`
	Agent     string           `json:"agent"`
	Cwd       string           `json:"cwd"`
	Title     string           `json:"title"`
	State     HostSessionPhase `json:"state"`
	At        int64            `json:"at"`
	Pending   int              `json:"pending,omitempty"`
}

type GuestSessionItem struct {
	HostID    string `json:"hostId"`
	HostName  string `json:"hostName,omitempty"`
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd,omitempty"`
	Title     string `json:"title,omitempty"`
	AddedAt   int64  `json:"addedAt,omitempty"`
	Stale     bool   `json:"stale,omitempty"`
}

type GuestTokenRecord struct {
	ID         string             `json:"id"`
	Token      string             `json:"token"`
	Label      string             `json:"label"`
	CreatedAt  int64              `json:"createdAt"`
	ExpiresAt  int64              `json:"expiresAt"`
	Revoked    bool               `json:"revoked"`
	Sessions   []GuestSessionItem `json:"sessions"`
	LastUsedAt int64              `json:"lastUsedAt,omitempty"`
}

type SubscriberRole = string

//capri:enum SubscriberRole
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
	RoleGuest = "guest"
)

type SubscriberRow struct {
	ID          int64          `json:"id"`
	IP          string         `json:"ip,omitempty"`
	UserAgent   string         `json:"userAgent,omitempty"`
	Role        SubscriberRole `json:"role"`
	UserID      string         `json:"userId,omitempty"`
	UserLabel   string         `json:"userLabel,omitempty"`
	GuestID     string         `json:"guestId,omitempty"`
	GuestLabel  string         `json:"guestLabel,omitempty"`
	HostID      string         `json:"hostId,omitempty"`
	SessionID   string         `json:"sessionId,omitempty"`
	ConnectedAt int64          `json:"connectedAt"`
}

type HubRelayBucket struct {
	LeMs  uint64 `json:"leMs"`
	Count uint64 `json:"count"`
}

type HubRelayStats struct {
	Requests          uint64           `json:"requests"`
	Completed         uint64           `json:"completed"`
	Errors            uint64           `json:"errors"`
	Inflight          int64            `json:"inflight"`
	AvgMs             uint64           `json:"avgMs"`
	MaxMs             uint64           `json:"maxMs"`
	PercentileSamples *int             `json:"percentileSamples,omitempty"`
	P50Ms             uint64           `json:"p50Ms"`
	P95Ms             uint64           `json:"p95Ms"`
	P99Ms             uint64           `json:"p99Ms"`
	Buckets           []HubRelayBucket `json:"buckets,omitempty"`
	Overflow          uint64           `json:"overflow,omitempty"`
}

type HubStats struct {
	Relay *HubRelayStats `json:"relay,omitempty"`
}

type TodoStatus = string

//capri:enum TodoStatus
const (
	TodoOpen      = "todo"
	TodoCompleted = "completed"
)

type PrefsEntry struct {
	V    string `json:"v"`
	At   int64  `json:"at"`
	Site string `json:"site"`
	D    bool   `json:"d,omitempty"`
}

type FePrefsDoc struct {
	LiteReplay             *bool `json:"liteReplay,omitempty"`
	AutoTodoNewSession     *bool `json:"autoTodoNewSession,omitempty"`
	WorkspaceFullPath      *bool `json:"workspaceFullPath,omitempty"`
	EntryFadeIn            *bool `json:"entryFadeIn,omitempty"`
	StreamTextSmooth       *bool `json:"streamTextSmooth,omitempty"`
	UIMotion               *bool `json:"uiMotion,omitempty"`
	ThoughtLines           *int  `json:"thoughtLines,omitempty"`
	ToolDensityRank        *int  `json:"toolDensityRank,omitempty"`
	PageFlipOnSend         *bool `json:"pageFlipOnSend,omitempty"`
	SteerFollowUps         *bool `json:"steerFollowUps,omitempty"`
	QuestionTimeoutEnabled *bool `json:"questionTimeoutEnabled,omitempty"`
	QuestionTimeoutSecs    *int  `json:"questionTimeoutSecs,omitempty"`
}

type HubPrefsDoc struct {
	PinnedWorkspaces []string              `json:"pinnedWorkspaces,omitempty"`
	PinnedSessions   []string              `json:"pinnedSessions,omitempty"`
	Todos            map[string]TodoStatus `json:"todos,omitempty"`
	FePrefs          *FePrefsDoc           `json:"fePrefs,omitempty"`
	Entries          map[string]PrefsEntry `json:"entries,omitempty"`
}
