package hub

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bound the extra JSON work for diagnostics. A history page or attachment
// may be many megabytes, and log extraction must not duplicate it.
const diagnosticBodyLimit = 64 << 10

var (
	plainValue       = regexp.MustCompile(`^[A-Za-z0-9_.:/@+-]+$`)
	diagnosticURL    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s<>"']+`)
	diagnosticSecret = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+\S+|\b(?:sk-|gh[pousr]_|github_pat_|eyJ)[a-z0-9._-]{8,}`)
	// Drop the tail: cookies, quoted secrets and embedded payloads can all
	// include separators and spaces.
	privateField = regexp.MustCompile(`(?i)\b(?:[\w.-]*(?:token|secret|password|passwd|api[-_]?key|private[-_]?key|authorization|cookie|credentials?|pair[-_]?code)|ticket|prompt|blocks|messages|input|headers|env|argv|command|stdin|stdout|stderr)["']?\s*[:=]|-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	localPath    = regexp.MustCompile(`(?i)(?:[a-z]:[\\/]|/(?:users|home|private|var|tmp|root|mnt|opt)/)[^\s<>"']+`)
)

func clipLog(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "…"
}

func diagnosticText(s string) string {
	s = clipLog(strings.TrimSpace(s), 4096)
	if at := privateField.FindStringIndex(s); at != nil {
		s = s[:at[0]] + "[redacted]"
	}
	s = diagnosticURL.ReplaceAllString(s, "[url]")
	s = diagnosticSecret.ReplaceAllString(s, "[redacted]")
	s = localPath.ReplaceAllString(s, "[path]")
	return clipLog(s, 768)
}

// Escape spaces, control characters and delimiters in untrusted log fields.
func logValue(s string) string {
	s = clipLog(s, 256)
	if plainValue.MatchString(s) {
		return s
	}
	return strconv.Quote(s)
}

func logRef(id string) string {
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return fmt.Sprintf("%x", sum[:8])
}

type logFields struct{ strings.Builder }

func (f *logFields) add(key, value string) {
	if value != "" {
		fmt.Fprintf(&f.Builder, " %s=%s", key, logValue(value))
	}
}

func (f *logFields) detail(key, message string) {
	if message != "" {
		fmt.Fprintf(&f.Builder, " %s=%q", key, diagnosticText(message))
	}
}

// Select identifiers only. Never stringify a request, response, meta,
// error.data, agent update or tool output into the operator's log.
type logTarget struct {
	RuntimeID string `json:"runtimeId"`
	SessionID string `json:"sessionId"`
	PromptID  string `json:"promptId"`
	Meta      struct {
		PromptID string `json:"promptId"`
	} `json:"meta"`
}

func (f *logFields) target(t logTarget) {
	f.add("runtime", diagnosticText(t.RuntimeID))
	f.add("session_ref", logRef(t.SessionID))
	f.add("prompt_ref", logRef(cmp.Or(t.PromptID, t.Meta.PromptID)))
}

type logProblem struct {
	Code    json.RawMessage `json:"code"`
	Error   json.RawMessage `json:"error"`
	Message string          `json:"message"`
}

// JSON-RPC has numeric codes, while Hub delivery codes are strings.
func logCode(raw json.RawMessage) string {
	if len(raw) == 0 || len(raw) > 128 {
		return ""
	}
	var code string
	if raw[0] == '"' {
		_ = json.Unmarshal(raw, &code)
	} else if _, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		code = string(raw)
	}
	return diagnosticText(code)
}

func (p logProblem) describe(f *logFields) {
	var nested logProblem
	var message string
	if len(p.Error) > 0 {
		switch p.Error[0] {
		case '"':
			_ = json.Unmarshal(p.Error, &message)
		case '{':
			_ = json.Unmarshal(p.Error, &nested)
		}
	}
	f.add("code", cmp.Or(logCode(p.Code), logCode(nested.Code)))
	f.detail("error", cmp.Or(message, nested.Message, p.Message))
}
