package session

const (
	NativeSearchPath     = "/api/session/search"
	ArchivedSessionsPath = "/api/session/archived"
	ChangeArchivePath    = "/api/session/archive"
)

// SessionArchive indicates read-only native archive replay without a live
// session/load recap stream. Trash and search actions are granted separately.
//
//capri:capability
const (
	NativeHistorySearch = "nativeHistorySearch"
	HistorySummaryOnly  = "historySummaryOnly"
	NativeArchive       = "nativeArchive"
	NativeDelete        = "nativeDelete"
	NativeDirectDelete  = "nativeDirectDelete"
)

type ArchiveAction = string

//capri:enum ArchiveAction
const (
	ArchiveSession        = "archive"
	RestoreSession        = "restore"
	DeleteArchivedSession = "delete"
	DeleteVisibleSession  = "deleteDirect"
)

type NativeSearchRequest struct {
	RuntimeID string `json:"runtimeId"`
	Query     string `json:"query,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type NativeSessionHit struct {
	SessionID string `json:"sessionId"`
	RuntimeID string `json:"runtimeId"`
	Cwd       string `json:"cwd"`
	Summary   string `json:"summary"`
	UpdatedAt string `json:"updatedAt"`
	Snippet   string `json:"snippet,omitempty"`
}

type ArchiveChange struct {
	Target
	RuntimeID string        `json:"runtimeId"`
	Action    ArchiveAction `json:"action"`
}
