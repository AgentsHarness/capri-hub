//capri:module magpie
package session

// Magpie is queried on the selected device, independently of the active agent.
const MagpieUsagePath = "/api/host/magpie/usage"

// Omitted mode keeps the original synchronous snapshot for older clients.
type MagpieMode = string

//capri:enum MagpieMode
const (
	MagpieOpen    = "open"
	MagpieRead    = "read"
	MagpieRefresh = "refresh"
)

func ParseMagpieMode(values []string) (MagpieMode, bool) {
	if len(values) == 0 {
		return "", true
	}
	if len(values) == 1 {
		switch values[0] {
		case MagpieOpen, MagpieRead, MagpieRefresh:
			return values[0], true
		}
	}
	return "", false
}

type MagpiePeriod = string

//capri:enum MagpiePeriod
const (
	MagpieToday = "today"
	MagpieWeek  = "7d"
	MagpieMonth = "30d"
)

func ParseMagpiePeriod(values []string) (MagpiePeriod, bool) {
	if len(values) == 0 {
		return MagpieToday, true
	}
	if len(values) == 1 {
		switch values[0] {
		case "", MagpieToday:
			return MagpieToday, true
		case MagpieWeek, MagpieMonth:
			return values[0], true
		}
	}
	return "", false
}

// Only display fields cross the relay. Account pins, caller keys, upstream
// errors, local paths and individual sessions stay on the Host.
type MagpieWindow struct {
	Name      string   `json:"name"`
	Used      *float64 `json:"used,omitempty"`
	Remaining *float64 `json:"remaining,omitempty"`
	Amount    *float64 `json:"amount,omitempty"`
	Limit     *float64 `json:"limit,omitempty"`
	Unit      string   `json:"unit,omitempty"`
	Display   string   `json:"display,omitempty"`
	ResetsAt  string   `json:"resetsAt,omitempty"`
}

type MagpieQuota struct {
	Provider    string         `json:"provider"`
	Name        string         `json:"name,omitempty"`
	Alias       string         `json:"alias,omitempty"`
	Plan        string         `json:"plan,omitempty"`
	Balance     string         `json:"balance,omitempty"`
	Windows     []MagpieWindow `json:"windows,omitempty"`
	Usage       *MagpieTotals  `json:"usage,omitempty"`
	ReadAt      string         `json:"readAt,omitempty"`
	Stale       bool           `json:"stale,omitempty"`
	Until       string         `json:"until,omitempty"`
	Unavailable bool           `json:"unavailable,omitempty"`
}

type MagpieTotals struct {
	Calls      int64    `json:"calls"`
	Errors     int64    `json:"errors"`
	Input      int64    `json:"input"`
	Output     int64    `json:"output"`
	CacheRead  int64    `json:"cache_read"`
	CacheWrite int64    `json:"cache_write"`
	Reasoning  int64    `json:"reasoning"`
	Cost       *float64 `json:"cost,omitempty"`
	Unpriced   int64    `json:"unpriced"`
	Credits    *float64 `json:"credits,omitempty"`
}

type MagpieBreakdown struct {
	MagpieTotals
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"`
	Name     string `json:"name,omitempty"`
	Label    string `json:"label,omitempty"`
}

type MagpieUsage struct {
	MagpieTotals
	Period       MagpiePeriod      `json:"period"`
	Since        string            `json:"since,omitempty"`
	SessionCount int64             `json:"sessionCount,omitempty"`
	Retried      int64             `json:"retried,omitempty"`
	Canceled     int64             `json:"canceled,omitempty"`
	Providers    []MagpieBreakdown `json:"providers,omitempty"`
	Models       []MagpieBreakdown `json:"models,omitempty"`
	Agents       []MagpieBreakdown `json:"agents,omitempty"`
	Series       []MagpieBreakdown `json:"series,omitempty"`
}

type MagpieSnapshot struct {
	HostID     string        `json:"hostId"`
	Refreshing bool          `json:"refreshing,omitempty"`
	Quotas     []MagpieQuota `json:"quotas"`
	Usage      *MagpieUsage  `json:"usage,omitempty"`
	QuotaError string        `json:"quotaError,omitempty"`
	UsageError string        `json:"usageError,omitempty"`
}
