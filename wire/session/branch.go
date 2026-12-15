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

type BranchAction = string

//capri:enum BranchAction
const (
	BranchActionList  = "list"
	BranchActionTree  = "tree"
	BranchActionClone = "clone"
	BranchActionFork  = "fork"
)

type RewindAction = string

//capri:enum RewindAction
const (
	RewindActionList    = "list"
	RewindActionPreview = "preview"
	RewindActionExecute = "execute"
)

type RewindMode = string

//capri:enum RewindMode
const (
	ConversationOnly     = "conversation_only"
	FilesOnly            = "files_only"
	ConversationAndFiles = "all"
)

type CompactRequest struct {
	SessionID          string `json:"sessionId"`
	CustomInstructions string `json:"customInstructions,omitempty"`
}

// EntryID is an opaque provider locator from list, tree or the optional
// branchEntryId on a history envelope. It is never a window offset.
type BranchRequest struct {
	Target
	RuntimeID string       `json:"runtimeId,omitempty"`
	Action    BranchAction `json:"action"`
	EntryID   string       `json:"entryId,omitempty"`
}

type BranchMessage struct {
	Index   *int   `json:"index,omitempty"` // display only
	EntryID string `json:"entryId"`
	Text    string `json:"text"`
}

type BranchNode struct {
	BranchMessage
	Role     string  `json:"role"`
	Label    *string `json:"label,omitempty"`
	Depth    int     `json:"depth"`
	Leaf     bool    `json:"leaf"`
	Forkable bool    `json:"forkable"`
}

type BranchResult struct {
	SessionID    string  `json:"sessionId,omitempty"`
	Cwd          string  `json:"cwd,omitempty"`
	RuntimeID    string  `json:"runtimeId,omitempty"`
	IncludesTurn *bool   `json:"includesTurn,omitempty"`
	Warning      string  `json:"warning,omitempty"`
	CanReopen    bool    `json:"canReopen,omitempty"`
	Text         *string `json:"text,omitempty"`
	// A list or tree response always carries its array, even when empty.
	Messages []BranchMessage `json:"messages,omitzero"`
	Tree     []BranchNode    `json:"tree,omitzero"`
	LeafID   *string         `json:"leafId,omitempty"`
}

type RewindRequest struct {
	Target
	RuntimeID        string       `json:"runtimeId"`
	Action           RewindAction `json:"action"`
	EntryID          string       `json:"entryId,omitempty"`
	Mode             RewindMode   `json:"mode,omitempty"`
	PreviewID        string       `json:"previewId,omitempty"`
	Confirmed        bool         `json:"confirmed,omitempty"`
	ConfirmConflicts bool         `json:"confirmConflicts,omitempty"`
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
	Points            []RewindPoint    `json:"points,omitzero"`
	PreviewID         string           `json:"previewId,omitempty"`
	Mode              RewindMode       `json:"mode,omitempty"`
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
