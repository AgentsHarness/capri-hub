//capri:module git
package session

// Typed Git workspace and repository contracts shared across Host and FE.

type GitFileChangeType = string

//capri:enum GitFileChangeType
const (
	GitChangeCreate     = "create"
	GitChangeEdit       = "edit"
	GitChangeDelete     = "delete"
	GitChangeRename     = "rename"
	GitChangeCopy       = "copy"
	GitChangeTypechange = "typechange"
	GitChangeUntracked  = "untracked"
)

type GitFileChange struct {
	Path       string            `json:"path"`
	OldPath    string            `json:"oldPath,omitempty"`
	Type       GitFileChangeType `json:"type"`
	Staged     *bool             `json:"staged,omitempty"`
	Additions  int               `json:"additions"`
	Deletions  int               `json:"deletions"`
	Patch      string            `json:"patch,omitempty"`
	PatchBytes int               `json:"patchBytes,omitempty"`
	PatchLines int               `json:"patchLines,omitempty"`
	OldText    string            `json:"oldText,omitempty"`
	NewText    string            `json:"newText,omitempty"`
}

type GitStatusData struct {
	Root       string          `json:"root,omitempty"`
	MainRoot   string          `json:"mainRoot,omitempty"`
	IsWorktree bool            `json:"isWorktree,omitempty"`
	Branch     string          `json:"branch,omitempty"`
	Commit     string          `json:"commit,omitempty"`
	Upstream   string          `json:"upstream,omitempty"`
	RemoteURL  string          `json:"remoteUrl,omitempty"`
	Ahead      int             `json:"ahead,omitempty"`
	Behind     int             `json:"behind,omitempty"`
	Staged     []GitFileChange `json:"staged"`
	Unstaged   []GitFileChange `json:"unstaged"`
}

type GitDiffsData struct {
	Files []GitFileChange `json:"files"`
}

type GitReadFile struct {
	Path     string `json:"path"`
	Version  string `json:"version"`
	Content  string `json:"content"`
	IsBinary bool   `json:"isBinary,omitempty"`
}

type GitReadFilesData struct {
	Files  []GitReadFile `json:"files"`
	Errors []any         `json:"errors,omitempty"`
}

type GitBranch struct {
	Name     string `json:"name"`
	Current  bool   `json:"current,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	Commit   string `json:"commit,omitempty"`
}

type GitBranchesData struct {
	Branches []GitBranch `json:"branches"`
	RepoRoot string      `json:"repoRoot,omitempty"`
}

type GitRepoState struct {
	MergeInProgress      bool     `json:"mergeInProgress"`
	RebaseInProgress     bool     `json:"rebaseInProgress"`
	CherryPickInProgress bool     `json:"cherryPickInProgress"`
	Conflicts            []string `json:"conflicts"`
	ConflictCount        int      `json:"conflictCount"`
}

type GitStashItem struct {
	Index   int    `json:"index"`
	Ref     string `json:"ref"`
	Hash    string `json:"hash"`
	Date    string `json:"date"`
	Message string `json:"message"`
}
