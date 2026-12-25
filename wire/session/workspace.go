package session

// Workspace capabilities belong to the authenticated device, independently
// of RuntimeInfo.CapabilityVersion. Version 1 makes every flag opt-in.
const (
	WorkspaceVersion     = 1
	WorkspaceSearchPath  = "/api/workspace/search"
	WorkspaceContentPath = "/api/workspace/content"
	WorkspaceFilePath    = "/api/workspace/file"
	WorkspaceGitPath     = "/api/workspace/git/"
	GitLogPath           = "/api/git/log"
)

//capri:capability
const (
	FileReferences        = "fileReferences"
	AdditionalDirectories = "additionalDirectories"
)

type WorkspaceCapabilities struct {
	Version       int  `json:"version"`
	Dirs          bool `json:"dirs"`
	Mkdir         bool `json:"mkdir"`
	PathSearch    bool `json:"pathSearch"`
	ContentSearch bool `json:"contentSearch"`
	FilePreview   bool `json:"filePreview,omitempty"`
	GitRead       bool `json:"gitRead"`
	GitWrite      bool `json:"gitWrite"`
	GitSync       bool `json:"gitSync"`
	Worktree      bool `json:"worktree"`
	FileBrowse    bool `json:"fileBrowse,omitempty"`
}

type GitLogEntry struct {
	Hash      string   `json:"hash"`
	ShortHash string   `json:"shortHash"`
	Author    string   `json:"author"`
	Email     string   `json:"email"`
	Timestamp int64    `json:"timestamp"` // Unix seconds, author time
	Date      string   `json:"date"`      // ISO 8601
	Message   string   `json:"message"`
	Refs      string   `json:"refs,omitempty"`
	Parents   []string `json:"parents"`
	Body      string   `json:"body,omitempty"`
}
