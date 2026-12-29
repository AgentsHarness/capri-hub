//capri:module library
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

type NativeSearchResponse struct {
	OK            bool               `json:"ok"`
	Result        []NativeSessionHit `json:"result"`
	Bootstrapping bool               `json:"bootstrapping,omitempty"`
}

type ArchiveChange struct {
	SessionID string        `json:"sessionId"`
	Cwd       string        `json:"cwd,omitempty"`
	RuntimeID string        `json:"runtimeId"`
	Action    ArchiveAction `json:"action"`
}
