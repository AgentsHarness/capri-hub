package session

const (
	BranchPath         = "/api/session/branch"
	RewindPath         = "/api/session/rewind"
	WorktreeResumePath = "/api/git/worktree/resume-session"
)

//capri:capability
const (
	WorktreeResume     = "worktreeResume"
	Clone              = "clone"
	Fork               = "fork" // includes list of selectable prompts
	BranchTree         = "branchTree"
	ForkIncludesTurn   = "forkIncludesTurn"  // otherwise stop before the prompt and return text
	ForkCommandClones  = "forkCommandClones" // preserve the full-copy slash command
	RewindConversation = "rewindConversation"
	RewindFiles        = "rewindFiles"
	RewindAll          = "rewindAll"
)

const (
	ConversationOnly     = "conversation_only"
	FilesOnly            = "files_only"
	ConversationAndFiles = "all"
)

// EntryID is an opaque provider locator from list, tree or the optional
// branchEntryId on a history envelope. It is never a window offset.
type BranchRequest struct {
	Target
	RuntimeID string `json:"runtimeId,omitempty"`
	Action    string `json:"action"` // list, tree, clone, fork
	EntryID   string `json:"entryId,omitempty"`
}

type BranchMessage struct {
	EntryID string `json:"entryId"`
	Text    string `json:"text"`
}

type RewindRequest struct {
	Target
	RuntimeID        string `json:"runtimeId"`
	Action           string `json:"action"` // list, preview, execute
	EntryID          string `json:"entryId,omitempty"`
	Mode             string `json:"mode,omitempty"`
	PreviewID        string `json:"previewId,omitempty"`
	Confirmed        bool   `json:"confirmed,omitempty"`
	ConfirmConflicts bool   `json:"confirmConflicts,omitempty"`
}

type RewindPoint struct {
	EntryID        string `json:"entryId"`
	Index          int    `json:"index"` // display only
	Timestamp      any    `json:"timestamp,omitempty"`
	Summary        string `json:"summary,omitempty"`
	HasFileChanges bool   `json:"hasFileChanges"`
}

type RewindConflict struct {
	Path         string `json:"path"`
	ConflictType string `json:"conflictType"`
}

type RewindResult struct {
	Points            []RewindPoint    `json:"points,omitempty"`
	PreviewID         string           `json:"previewId,omitempty"`
	Mode              string           `json:"mode,omitempty"`
	TargetPromptIndex *int             `json:"targetPromptIndex,omitempty"`
	PromptText        string           `json:"promptText,omitempty"`
	CleanFiles        []string         `json:"cleanFiles,omitempty"`
	Conflicts         []RewindConflict `json:"conflicts,omitempty"`
	RevertedFiles     []string         `json:"revertedFiles,omitempty"`
	Warning           string           `json:"warning,omitempty"`
}

type WorktreeResumeRequest struct {
	SessionID    string `json:"sessionId"`
	RuntimeID    string `json:"runtimeId,omitempty"`
	SourceCwd    string `json:"sourceCwd"`
	CopyMode     string `json:"copyMode,omitempty"`
	WorktreeType string `json:"worktreeType,omitempty"`
	RestoreCode  *bool  `json:"restoreCode,omitempty"`
	GitRef       string `json:"gitRef,omitempty"`
}
