package session

import "time"

// UsageReport 是一次用量聚合的结果。
type UsageReport struct {
	UsageIsIncomplete bool `json:"usageIsIncomplete,omitempty"`
	// From/To 归一化后的时间窗口（unix 秒）。
	From     int64             `json:"from,omitempty"`
	To       int64             `json:"to,omitempty"`
	Sessions int               `json:"sessions"`
	Total    Tokens            `json:"total"`
	ByModel  map[string]Tokens `json:"byModel,omitempty"`
	// CoverageFrom/CoverageTo 是本次聚合实际覆盖到的数据区间（unix 秒），
	// 即统计到的回合事件里最早/最晚的时刻。与 From/To 不同：窗口是「用户
	// 要的范围」，覆盖是「数据实际存在到哪」，两者不一致时 FE 需要如实
	// 标注，否则「全部」会被误读为真的有全部历史。
	CoverageFrom int64 `json:"coverageFrom,omitempty"`
	CoverageTo   int64 `json:"coverageTo,omitempty"`
}

func NewUsageReport(from, to int64) *UsageReport {
	from, to = normalizeUsageWindow(from, to)
	return &UsageReport{From: from, To: to, ByModel: make(map[string]Tokens)}
}

func (rep *UsageReport) Add(model string, usage Tokens, timestamp int64) {
	addStat(&rep.Total, usage)
	addStatToModel(rep, model, usage)
	if timestamp > 0 && (rep.CoverageFrom == 0 || timestamp < rep.CoverageFrom) {
		rep.CoverageFrom = timestamp
	}
	rep.CoverageTo = max(rep.CoverageTo, timestamp)
}

// normalizeUsageWindow 把请求窗口归一化为 unix 秒：毫秒（>1e12）转秒，
// to<=0 取当前时刻，from<0 置 0，from>to 交换（防呆）。
func normalizeUsageWindow(from, to int64) (int64, int64) {
	if from > 1_000_000_000_000 {
		from /= 1000
	}
	if to > 1_000_000_000_000 {
		to /= 1000
	}
	if from < 0 {
		from = 0
	}
	if to <= 0 {
		to = time.Now().Unix()
	}
	if from > to {
		from, to = to, from
	}
	return from, to
}

// Merge combines disjoint sources. The producer deduplicates overlapping
// sources, such as a native journal and its checkpoint, before merging.
func (dst *UsageReport) Merge(src *UsageReport) {
	dst.UsageIsIncomplete = dst.UsageIsIncomplete || src.UsageIsIncomplete
	dst.Sessions += src.Sessions
	addStat(&dst.Total, src.Total)
	for model, st := range src.ByModel {
		addStatToModel(dst, model, st)
	}
	if src.CoverageFrom != 0 && (dst.CoverageFrom == 0 || src.CoverageFrom < dst.CoverageFrom) {
		dst.CoverageFrom = src.CoverageFrom
	}
	if src.CoverageTo > dst.CoverageTo {
		dst.CoverageTo = src.CoverageTo
	}
}

// addStat 把一个统计行累加进 dst。
func addStat(dst *Tokens, src Tokens) {
	dst.InputTokens += src.InputTokens
	dst.OutputTokens += src.OutputTokens
	dst.TotalTokens += src.TotalTokens
	dst.CachedReadTokens += src.CachedReadTokens
	dst.CacheCreationTokens += src.CacheCreationTokens
	dst.ReasoningTokens += src.ReasoningTokens
	dst.ModelCalls += src.ModelCalls
	dst.Turns += src.Turns
	finalizeUsageStat(dst)
}

// addStatToModel 累加进 ByModel[model]（map 索引不可取地址，先取后写）。
func addStatToModel(rep *UsageReport, model string, src Tokens) {
	if rep.ByModel == nil {
		rep.ByModel = make(map[string]Tokens)
	}
	st := rep.ByModel[model]
	addStat(&st, src)
	rep.ByModel[model] = st
}

// Finalize 为总计与每个模型条目计算派生命中率。
func (rep *UsageReport) Finalize() {
	finalizeUsageStat(&rep.Total)
	for model := range rep.ByModel {
		st := rep.ByModel[model]
		finalizeUsageStat(&st)
		rep.ByModel[model] = st
	}
}

// finalizeUsageStat 计算命中率 = cachedReadTokens / inputTokens（钳制
// [0,1]；无输入时为 0）。
func finalizeUsageStat(s *Tokens) {
	if s.InputTokens > 0 {
		rate := float64(s.CachedReadTokens) / float64(s.InputTokens)
		if rate > 1 {
			rate = 1
		}
		s.CacheHitRate = rate
	}
}
