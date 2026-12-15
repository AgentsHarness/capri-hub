package session

type HistoryDetail = string

//capri:enum HistoryDetail
const (
	DetailFull = "full"
	DetailMeta = "meta"
	DetailLite = "lite"
)

// UpdatesPage is one page of a session's stored updates (message history).
// Each element of Updates is the full JSONL storage envelope
// {timestamp, method, params}, as returned by the x.ai/session/updates
// extension.
//
// PromptStarts is the agent-side index of every user-message turn start
// (line offsets in updates.jsonl). Present on turnIndex responses; the
// FE uses it for per-turn history paging (load one previous user turn).
// Empty/nil when the agent omitted it (offset/limit pages, older agents).
type UpdatesPage struct {
	Updates      []any `json:"updates,omitzero"`
	TotalCount   int   `json:"totalCount"`
	HasMore      bool  `json:"hasMore"`
	PromptStarts []int `json:"promptStarts,omitempty"`
	// PromptPreviews 与 PromptStarts 平行：每个存活轮次的首行预览（轮次
	// 目录用）。只在本地归一化路径可用（透传路径无该键 → FE 回退为「已
	// 加载轮才有预览」）。见 session_history.go turnIndexesOf。
	PromptPreviews []string `json:"promptPreviews,omitempty"`
	// Btw：/btw 侧问回放记录（btw_history.jsonl；只在本地归一化路径可用，
	// agent 透传路径不带）。不占 msgSeq 空间，分页游标不受影响。
	Btw []SessionBtw `json:"btw,omitempty"`
	// The HTTP response exposes projection metadata only after applying it.
	Projected    string `json:"-"`
	OmittedBytes int64  `json:"-"`
}

// SessionBtw 是一条 /btw 侧问的回放记录，由 host 从 agent 落盘的
// btw_history.jsonl（xai-grok-shell persistence::BtwEntry，camelCase）读出。
// AfterMsgSeq 是时间线插入锚点：askedAt 之前最近一条信封的 msgSeq；-1 =
// 早于全部信封（置顶）。FE 按「msgSeq ≤ 锚点的最后一条之后」拼接。
type SessionBtw struct {
	BtwSessionId string `json:"btwSessionId"`
	AskedAt      int64  `json:"askedAt"` // epoch ms
	Question     string `json:"question"`
	Answer       string `json:"answer,omitempty"`
	Err          string `json:"error,omitempty"`
	Success      bool   `json:"success"`
	Model        string `json:"model,omitempty"`
	AfterMsgSeq  int    `json:"afterMsgSeq"`
}

// Offset and limit address the normalized timeline. TurnIndex selects a
// tail by user turns and takes priority. Detail is a host projection.
type SessionUpdatesOpts struct {
	Offset    *int64        `json:"offset,omitempty"`
	Limit     *int          `json:"limit,omitempty"`
	Stream    bool          `json:"stream,omitempty"`
	ChunkSize *int          `json:"chunkSize,omitempty"`
	TurnIndex *int          `json:"turnIndex,omitempty"`
	Detail    HistoryDetail `json:"detail,omitempty"`
}

// UpdatesResponse distinguishes metadata-only pages (updates absent) from
// empty histories (updates: []). Goal is explicitly null when unavailable.
type UpdatesResponse struct {
	OK        bool   `json:"ok"`
	SessionID string `json:"sessionId"`
	UpdatesPage
	Projected    HistoryDetail  `json:"projected,omitempty"`
	OmittedBytes *int64         `json:"omittedBytes,omitempty"`
	Streamed     bool           `json:"streamed,omitempty"`
	Goal         map[string]any `json:"goal"`
}
