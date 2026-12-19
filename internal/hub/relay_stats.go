package hub

import (
	"slices"
	"sync"
	"time"
)

// relayLatencyBuckets are coarse upper bounds in milliseconds for the
// debug-only latency histogram exposed by GET /api/stats. This is a
// troubleshooting aid, not a metrics backend.
const relayLatencyBucketCount = 15
const relayPercentileWindow = 1000

var relayLatencyBuckets = [relayLatencyBucketCount]uint64{
	10, 25, 50, 100, 250,
	500, 1000, 2000, 5000, 10000,
	30000, 60000, 300000, 900000, 2700000,
}

// relayStats aggregates relay request outcomes for the debug snapshot. It
// deliberately has no labels and no external dependency: the operator can
// answer "is relay slow?" with one curl to /api/stats.
type relayStats struct {
	mu       sync.Mutex
	inflight int64
	requests uint64
	errors   uint64
	totalMs  uint64
	maxMs    uint64
	buckets  [relayLatencyBucketCount]uint64
	overflow uint64
	recentMs [relayPercentileWindow]uint64
}

func (s *relayStats) begin() {
	s.mu.Lock()
	s.inflight++
	s.mu.Unlock()
}

// end records one finished relay attempt. err is the transport/relay error
// seen by the hub; a successful HTTP response from the host is not an error,
// even when its status is 4xx.
func (s *relayStats) end(d time.Duration, err error) {
	ms := uint64(max(d.Milliseconds(), 0))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	s.recentMs[s.requests%relayPercentileWindow] = ms
	s.requests++
	if err != nil {
		s.errors++
	}
	s.totalMs += ms
	s.maxMs = max(s.maxMs, ms)
	for i, upper := range relayLatencyBuckets {
		if ms <= upper {
			s.buckets[i]++
			return
		}
	}
	s.overflow++
}

type relayBucket struct {
	LeMs  uint64 `json:"leMs"`
	Count uint64 `json:"count"`
}

type relayStatSnapshot struct {
	Requests          uint64        `json:"requests"`
	Completed         uint64        `json:"completed"`
	Errors            uint64        `json:"errors"`
	Inflight          int64         `json:"inflight"`
	AvgMs             uint64        `json:"avgMs"`
	MaxMs             uint64        `json:"maxMs"`
	PercentileSamples int           `json:"percentileSamples"`
	P50Ms             uint64        `json:"p50Ms"`
	P95Ms             uint64        `json:"p95Ms"`
	P99Ms             uint64        `json:"p99Ms"`
	Buckets           []relayBucket `json:"buckets,omitempty"`
	Overflow          uint64        `json:"overflow,omitempty"`
}

func (s *relayStats) snapshot() relayStatSnapshot {
	s.mu.Lock()
	out := relayStatSnapshot{
		Requests:          s.requests,
		Completed:         s.requests - s.errors,
		Errors:            s.errors,
		Inflight:          s.inflight,
		MaxMs:             s.maxMs,
		Overflow:          s.overflow,
		PercentileSamples: int(min(s.requests, relayPercentileWindow)),
	}
	if s.requests > 0 {
		out.AvgMs = s.totalMs / s.requests
	}
	recent := s.recentMs
	buckets := s.buckets
	s.mu.Unlock()

	out.Buckets = make([]relayBucket, 0, relayLatencyBucketCount)
	var cumulative uint64
	for i, upper := range relayLatencyBuckets {
		cumulative += buckets[i]
		out.Buckets = append(out.Buckets, relayBucket{LeMs: upper, Count: cumulative})
	}
	if out.PercentileSamples == 0 {
		return out
	}
	slices.Sort(recent[:out.PercentileSamples])
	percentile := func(percent int) uint64 {
		rank := (out.PercentileSamples*percent + 99) / 100
		return recent[rank-1]
	}
	out.P50Ms = percentile(50)
	out.P95Ms = percentile(95)
	out.P99Ms = percentile(99)
	return out
}
