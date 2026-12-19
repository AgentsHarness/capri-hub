package hub

import (
	"context"
	"testing"
	"time"
)

func TestRelayStatsSnapshot(t *testing.T) {
	var s relayStats
	s.begin()
	if empty := s.snapshot(); empty.PercentileSamples != 0 || empty.Inflight != 1 || empty.P99Ms != 0 {
		t.Fatalf("pending request counted as a sample: %+v", empty)
	}
	s.end(5*time.Millisecond, nil)
	s.begin()
	s.end(83*time.Millisecond, nil)
	s.begin()
	s.end(2100*time.Millisecond, context.Canceled)

	got := s.snapshot()
	if got.Requests != 3 || got.Completed != 2 || got.Errors != 1 || got.Inflight != 0 {
		t.Fatalf("counts = %+v, want 3/2/1/0", got)
	}
	if got.AvgMs != 729 || got.MaxMs != 2100 {
		t.Fatalf("latency = avg %d max %d, want 729/2100", got.AvgMs, got.MaxMs)
	}
	if got.PercentileSamples != 3 || got.P50Ms != 83 || got.P95Ms != 2100 || got.P99Ms != 2100 {
		t.Fatalf("percentiles = %+v, want 83/2100/2100 from 3 samples", got)
	}
	if len(got.Buckets) != relayLatencyBucketCount {
		t.Fatalf("buckets len = %d, want %d", len(got.Buckets), relayLatencyBucketCount)
	}
	if got.Buckets[3].LeMs != 100 || got.Buckets[3].Count != 2 {
		t.Fatalf("bucket[3] = %+v, want le=100 count=2", got.Buckets[3])
	}
	if got.Buckets[relayLatencyBucketCount-1].Count != 3 {
		t.Fatalf("last cumulative count = %d, want 3", got.Buckets[relayLatencyBucketCount-1].Count)
	}
}

func TestRelayStatsRollingPercentiles(t *testing.T) {
	var stats relayStats
	for latency := 1000; latency > 0; latency-- {
		stats.begin()
		stats.end(time.Duration(latency)*time.Millisecond, nil)
	}
	full := stats.snapshot()
	if full.PercentileSamples != 1000 || full.P50Ms != 500 || full.P95Ms != 950 || full.P99Ms != 990 {
		t.Fatalf("full window: %+v", full)
	}

	for range 500 {
		stats.begin()
		stats.end(0, nil)
	}
	got := stats.snapshot()
	if got.PercentileSamples != 1000 || got.P50Ms != 0 || got.P95Ms != 450 || got.P99Ms != 490 {
		t.Fatalf("after replacing the oldest 500 samples: %+v", got)
	}
	if got.Requests != 1500 || got.AvgMs != 333 || got.MaxMs != 1000 || got.Buckets[relayLatencyBucketCount-1].Count != 1500 {
		t.Fatalf("cumulative stats after rollover: %+v", got)
	}
}

func TestDispatchOptsUnknownHostRecordsRelayStats(t *testing.T) {
	h := NewWithDir("")
	_, err := h.DispatchOpts(context.Background(), "missing", "GET", "/api/x", nil, DispatchOptions{})
	if err == nil {
		t.Fatal("DispatchOpts to an unknown host returned nil error")
	}
	got := h.Stats().Relay
	if got.Requests != 1 || got.Errors != 1 || got.Inflight != 0 {
		t.Fatalf("relay stats = %+v, want one error and no inflight", got)
	}
}
