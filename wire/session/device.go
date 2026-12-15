package session

// Device discovery, local control and Hub pairing are independent of a runtime.
const (
	HostsPath           = "/api/hosts"
	ProbePath           = "/api/probe"
	HostPerformancePath = "/api/host/performance"
	HostRenamePath      = "/api/host/rename"
	HostQuitPath        = "/api/host/quit"
	HubStatePath        = "/api/hub/state"
	HubPairPath         = "/api/hub/pair"
	HubReusePath        = "/api/hub/reuse"
	HubDisconnectPath   = "/api/hub/disconnect"
	LocalDirsPath       = "/api/local/dirs"
	LocalMkdirPath      = "/api/local/mkdir"
	ShellPath           = "/api/shell"
)

// Repository operations return their results directly in the response envelope.
const (
	GitInitPath         = "/api/git/init"
	GitStatePath        = "/api/git/state"
	GitFetchPath        = "/api/git/fetch"
	GitPullPath         = "/api/git/pull"
	GitPushPath         = "/api/git/push"
	GitStashListPath    = "/api/git/stash/list"
	GitStashPopPath     = "/api/git/stash/pop"
	GitStashDropPath    = "/api/git/stash/drop"
	GitBranchCreatePath = "/api/git/branch/create"
	GitBranchDeletePath = "/api/git/branch/delete"
)

// Workspace Git operations return a nested result under the WorkspaceGitPath prefix.
const (
	WorkspaceGitStatusPath         = "/api/workspace/git/status"
	WorkspaceGitDiffPath           = "/api/workspace/git/diff"
	WorkspaceGitDiffsPath          = "/api/workspace/git/diffs"
	WorkspaceGitFilesPath          = "/api/workspace/git/files"
	WorkspaceGitBranchesPath       = "/api/workspace/git/branches"
	WorkspaceGitStagePath          = "/api/workspace/git/stage"
	WorkspaceGitUnstagePath        = "/api/workspace/git/unstage"
	WorkspaceGitStageHunkPath      = "/api/workspace/git/stage-hunk"
	WorkspaceGitDiscardPath        = "/api/workspace/git/discard"
	WorkspaceGitCommitPath         = "/api/workspace/git/commit"
	WorkspaceGitCheckoutPath       = "/api/workspace/git/checkout"
	WorkspaceGitStashPath          = "/api/workspace/git/stash"
	WorkspaceGitWorktreeCreatePath = "/api/workspace/git/worktree/create"
)
