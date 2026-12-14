package session

import "testing"

func TestMergeUsesWeightedTotalsAndCoverage(t *testing.T) {
	a := NewUsageReport(1700000002000, 1700000000000)
	b := NewUsageReport(a.From, a.To)
	a.Add("a", Tokens{InputTokens: 100, CachedReadTokens: 90}, 1700000002)
	b.Add("a", Tokens{InputTokens: 200, CachedReadTokens: 0}, 1700000000)
	b.Add("b", Tokens{InputTokens: 100, CachedReadTokens: 10}, 1700000001)
	a.Sessions, b.Sessions = 1, 1
	a.Merge(b)
	if a.From != 1700000000 || a.To != 1700000002 || a.CoverageFrom != a.From || a.CoverageTo != a.To || a.Sessions != 2 {
		t.Fatal(a)
	}
	if a.Total.CacheHitRate != 0.25 || a.ByModel["a"].CacheHitRate != 0.3 || a.ByModel["b"].CacheHitRate != 0.1 {
		t.Fatal(a)
	}
}
