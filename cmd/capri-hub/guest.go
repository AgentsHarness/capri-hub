package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AgentsHarness/capri-hub/internal/hub"
	"github.com/AgentsHarness/capri-hub/wire"
	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

// The guest POST allowlist. Only routes marked withCwd receive the directory
// from the session grant. Guests can also GET the redacted device status.
var guestSessionPaths = map[string]struct{ withCwd bool }{
	capri.UpdatesPath:    {withCwd: true},
	capri.ActivityPath:   {withCwd: true},
	capri.StatsPath:       {withCwd: true},
	capri.SessionPlanPath: {withCwd: true},
	capri.InfoPath:        {withCwd: true},
	capri.GitInfoPath:    {withCwd: true},
	capri.TaskOutputPath: {withCwd: true},
	capri.DetailsPath:    {},
	capri.UsagePath:      {},
}

// The Host supplies a normalized interaction kind. Keep only the count and
// the oldest live request for this session, including pre-open requests.
func deriveGuestPending(reqs []capri.PendingReq, sessionID string, now int64) *capri.GuestPendingInput {
	var summary capri.GuestPendingInput
	seen := map[string]bool{}
	for _, req := range reqs {
		if req.SessionID != sessionID || req.DeadlineAt > 0 && req.DeadlineAt <= now {
			continue
		}
		if req.RequestID != "" {
			if seen[req.RequestID] {
				continue
			}
			seen[req.RequestID] = true
		}
		if summary.Count == 0 || req.ReceivedAt > 0 && (summary.ReceivedAt == 0 || req.ReceivedAt < summary.ReceivedAt) {
			summary.Kind = req.GuestKind()
			summary.ReceivedAt = max(0, req.ReceivedAt)
		}
		summary.Count++
	}
	if summary.Count == 0 {
		return nil
	}
	return &summary
}

// Rebuild the target from the exact session grant. Child history additionally
// requires an explicit, recorded parent and inherits only the parent's cwd.
func enforceGuestRelay(h *hub.Hub, ident identity, hostID, path string, body []byte) ([]byte, bool) {
	rule, ok := guestSessionPaths[path]
	if !ok {
		return nil, false
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return nil, false
	}
	requested, _ := obj["sessionId"].(string)
	if requested == "" {
		return nil, false
	}
	grantID := requested
	if parent, exists := obj["parentSessionId"]; exists {
		id, _ := parent.(string)
		if path != capri.UpdatesPath || id == "" || h == nil || h.GuestParentOf(hostID, requested) != id {
			return nil, false
		}
		grantID = id
	}
	sid, cwd := ident.sessionFor(hostID, grantID)
	if sid == "" || path == capri.TaskOutputPath && cwd == "" {
		return nil, false
	}
	// Never forward alternate spellings that Go might decode over the target.
	target := map[string]any{"sessionId": requested}
	if rule.withCwd && cwd != "" {
		target["cwd"] = cwd
	}
	switch path {
	case capri.TaskOutputPath:
		task, _ := obj["taskId"].(string)
		if task == "" {
			return nil, false
		}
		target["taskId"] = task
	case capri.UpdatesPath:
		for _, k := range []string{"offset", "limit", "turnIndex", "detail"} {
			if v, ok := obj[k]; ok {
				target[k] = v
			}
		}
	}
	out, err := json.Marshal(target)
	return out, err == nil
}

// Only the selected session can contribute model options, activity and
// pending input. Never expose the owner's full device or session metadata.
func redactGuestStatus(ident identity, hostID, wanted string, body []byte) ([]byte, error) {
	var snap capri.HostSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, err
	}
	if snap.HostID == "" || snap.HostID != hostID {
		return nil, errors.New("status host mismatch")
	}
	guest := ident.asGuestToken()
	sid, cwd := snap.SessionID, snap.Cwd
	if wanted != "" && hub.GuestAllowsSession(guest, hostID, wanted) {
		sid, cwd = ident.sessionFor(hostID, wanted)
		if cwd == "" && sid == snap.SessionID {
			cwd = snap.Cwd
		}
	} else if !hub.GuestAllowsSession(guest, hostID, sid) {
		sid, cwd = ident.sessionFor(hostID, "")
	}
	if sid == "" {
		return nil, errors.New("guest session unavailable")
	}
	out := capri.GuestStatus{
		CapabilityVersion: snap.CapabilityVersion, HostID: hostID, HostName: snap.HostName, HomeDir: snap.HomeDir,
		Ready: snap.Ready, Booting: snap.Booting, SessionID: sid, Cwd: cwd,
		AgentStartedAt: snap.AgentStartedAt, PermissionMode: snap.PermissionMode,
	}
	if sid == snap.SessionID {
		out.Models, out.Modes, out.ConfigOptions = snap.Models, snap.Modes, snap.ConfigOptions
	}
	var session capri.SessionState
	for _, row := range snap.Roster {
		if row.SessionID == sid {
			session = row.SessionState
			break
		}
	}
	out.RuntimeID = session.RuntimeID
	out.Runtimes = guestActivityCatalog(snap.Runtimes, session.RuntimeID)
	out.Busy = session.Busy
	out.PendingInput = deriveGuestPending(snap.PendingRequests, sid, time.Now().UnixMilli())
	out.AwaitingInput = out.PendingInput != nil || snap.PendingRequests == nil && session.AwaitingInput
	// A driver may ask a question while opening a session, before a turn starts.
	out.SessionState = capri.SessionIdle
	if out.AwaitingInput {
		out.SessionState = capri.SessionAwaiting
	} else if out.Busy {
		out.SessionState = capri.SessionActive
	}
	return json.Marshal(out)
}

// handleRelay forwards a browser request to the host selected by the
// ?host= query param (default: hub's default host) and streams the
// host's answer back. For guests the target host and session are forced
// onto the token's whitelist before anything reaches a host.
func handleRelay(h *hub.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ident, _ := identityOf(r)
		// Idempotency-Key 只做校验和透传；scope 由认证身份生成，浏览器带来的
		// Idempotency-Scope 一律忽略，避免一个用户拿别人的 scope 重放 key。
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" {
			if err := wire.ValidateIdemKey(idemKey); err != nil {
				writeJSON(w, 400, map[string]any{"ok": false, "error": "invalid_idempotency_key"})
				return
			}
		}
		query, queryErr := url.ParseQuery(r.URL.RawQuery)
		path := r.URL.Path
		if !ident.isGuest() && r.Method == http.MethodGet && path == capri.MagpieUsagePath {
			w.Header().Set("Cache-Control", "no-store")
			period, ok := capri.ParseMagpiePeriod(query["period"])
			if queryErr != nil || !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "用量周期无效"})
				return
			}
			path += "?period=" + period
			mode, valid := capri.ParseMagpieMode(query["mode"])
			if !valid {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "额度刷新模式无效"})
				return
			}
			if mode != "" {
				path += "&mode=" + mode
			}
		}
		if !ident.isGuest() && r.Method == http.MethodGet && strings.HasPrefix(path, capri.ExtensionPrefix) {
			// Only forward the extension target. Hub routing, credentials and
			// guest session selection stay here. Keep repeated values so the
			// Host rejects ambiguous targets exactly as on a direct request.
			if queryErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_extension_target"})
				return
			}
			target := url.Values{}
			for _, field := range capri.ExtensionTargetFields() {
				target[field] = query[field]
			}
			path = (&url.URL{Path: path, RawQuery: target.Encode()}).RequestURI()
			if len(path) > http.DefaultMaxHeaderBytes {
				writeJSON(w, http.StatusRequestURITooLong, map[string]bool{"ok": false})
				return
			}
		}
		hostID := query.Get("host")
		if hostID == "" {
			hostID = ident.defaultHost(h)
		}
		if hostID == "" || !ident.allowsHost(h, hostID) {
			if hostID == "" {
				writeJSON(w, 503, map[string]any{"ok": false, "error": hub.ErrNoHost.Error()})
				return
			}
			msg := "无权访问该 Host"
			if ident.isGuest() {
				msg = "访客无权访问该 Host"
			}
			writeJSON(w, 403, map[string]any{"ok": false, "error": msg})
			return
		}
		const maxRelayBody = 5 << 20
		var body json.RawMessage
		if r.Body != nil {
			// Read one byte past the cap so an over-limit body is
			// rejected (413) instead of silently truncated into broken
			// JSON that the host then fails to parse.
			b, err := io.ReadAll(io.LimitReader(r.Body, maxRelayBody+1))
			if err != nil {
				writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if len(b) > maxRelayBody {
				writeJSON(w, 413, map[string]any{"ok": false, "error": "请求体过大（上限 5MB）"})
				return
			}
			body = b
		}
		if ident.isGuest() {
			allowed := r.Method == http.MethodGet && r.URL.Path == capri.StatusPath
			if r.Method == http.MethodPost {
				body, allowed = enforceGuestRelay(h, ident, hostID, r.URL.Path, body)
			}
			if !allowed {
				writeJSON(w, 403, map[string]any{"ok": false, "error": "访客无权访问该接口"})
				return
			}
		}
		var opts hub.DispatchOptions
		if idemKey != "" {
			opts = hub.DispatchOptions{IdemKey: idemKey, IdemScope: ident.idemScope()}
		}
		resp, err := h.DispatchOpts(r.Context(), hostID, r.Method, path, body, opts)
		if err != nil {
			var re *hub.RelayError
			if errors.As(err, &re) {
				body := map[string]any{"ok": false, "error": re.Message}
				if re.Code != "" {
					body["code"] = re.Code
				}
				writeJSON(w, re.Status, body)
			} else {
				writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			}
			return
		}
		// Guard against malformed host responses (e.g. missing/zero
		// status): net/http panics on WriteHeader(0), killing the request.
		status := resp.Status
		if status < 100 || status > 599 {
			status = 502
		}
		respBody := resp.Body
		if ident.isGuest() {
			guest, ok := h.GuestByID(ident.TokenID)
			target := relayedSessionID(body)
			if !ok || !guest.Active(time.Now()) || !guestIdentity(guest).allowsHost(h, hostID) || r.URL.Path != capri.StatusPath && !hub.GuestAllowsSession(guest, hostID, target) && (r.URL.Path != capri.UpdatesPath || !h.GuestChildAllowed(guest, hostID, target)) {
				writeJSON(w, 403, map[string]bool{"ok": false})
				return
			}
			ident = guestIdentity(guest)
			if status < 200 || status >= 300 {
				writeJSON(w, status, map[string]bool{"ok": false})
				return
			}
			switch r.URL.Path {
			case capri.GitInfoPath:
				var info struct {
					OK         bool   `json:"ok"`
					SessionID  string `json:"sessionId"`
					Branch     string `json:"branch"`
					IsWorktree bool   `json:"isWorktree"`
				}
				if json.Unmarshal(respBody, &info) != nil {
					writeJSON(w, 502, map[string]bool{"ok": false})
					return
				}
				info.SessionID = relayedSessionID(body)
				respBody, _ = json.Marshal(info)
			case capri.StatusPath:
				respBody, err = redactGuestStatus(ident, hostID, query.Get("session"), respBody)
				if err != nil {
					writeJSON(w, 502, map[string]bool{"ok": false})
					return
				}
			case capri.UpdatesPath:
				// 访客读历史时才补父子关系：早于本次页面打开（或早于 hub
				// 重启）派出的子代理，subagent_spawned 事件没经过本进程，
				// 这里从父会话的 updates.jsonl 里补回来。回退用的父会话取
				// 改写后的请求体（那是 host 实际读的那条会话）。
				respBody, err = hub.GuestHistory(respBody, target)
				if err != nil {
					writeJSON(w, 502, map[string]bool{"ok": false})
					return
				}
				h.NoteHistoryChildren(hostID, relayedSessionID(body), respBody)
			case capri.ActivityPath:
				respBody, err = guestActivity(h, hostID, target, respBody)
			case capri.TaskOutputPath:
				respBody, err = guestTaskOutput(target, body, respBody)
			}
			if err != nil {
				writeJSON(w, 502, map[string]bool{"ok": false})
				return
			}
		}
		writeRelayResponse(w, r, status, respBody)
	}
}

// writeRelayResponse writes the host's answer to the browser, gzipping it
// when the client asked for it. The relay used to hand back the host's JSON
// verbatim: a multi-megabyte session-history page then crossed the last hop
// uncompressed (measured: 2.18 MB of JSON ≈ 5–15 s on a few-Mbps link, vs
// 1.6 s for the 66 KB gzipped equivalent). The host↔hub uplink already has
// its own flate layer, so nothing on this path compressed before now.
func writeRelayResponse(w http.ResponseWriter, r *http.Request, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// Add, not Set: with CORS_ORIGINS configured, withCORS has already put
	// `Vary: Origin` on this very header map and overwriting it would let a
	// shared cache reuse an ACAO-bearing response for the wrong origin.
	w.Header().Add("Vary", "Accept-Encoding")
	// Same floor as the /ws/fe stream's minCompressSize: below it the gzip
	// header is not worth a round trip through the compressor.
	if len(body) >= minCompressSize && acceptsGzip(r) {
		var buf bytes.Buffer
		if err := gzipInto(&buf, body); err == nil && buf.Len() < len(body) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
			w.WriteHeader(status)
			_, _ = w.Write(buf.Bytes())
			return
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// acceptsGzip is true only when the client names gzip explicitly. A bare
// `*` is not enough: non-browser callers (curl, server-side fetchers) send
// it while being perfectly happy with identity, and compressing for them
// would only burn hub CPU.
func acceptsGzip(r *http.Request) bool {
	for _, tok := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(tok), ";")
		if !strings.EqualFold(name, "gzip") {
			continue
		}
		for _, kv := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
			if !ok || !strings.EqualFold(k, "q") {
				continue
			}
			if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q <= 0 {
				return false // "gzip;q=0" — explicitly refused
			}
		}
		return true
	}
	return false
}

// gzipBufPool reuses the deflate compressor state across responses; building
// it per call is a fixed multi-hundred-KB cost on a path that can carry
// tens of megabytes.
var gzipBufPool = sync.Pool{
	New: func() any {
		zw, err := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		if err != nil {
			// Only a bad level reaches here, and the level is a constant.
			panic("capri-hub: invalid gzip level: " + err.Error())
		}
		return zw
	},
}

func gzipInto(dst *bytes.Buffer, b []byte) error {
	zw := gzipBufPool.Get().(*gzip.Writer)
	defer gzipBufPool.Put(zw)
	zw.Reset(dst)
	if _, err := zw.Write(b); err != nil {
		return err
	}
	return zw.Close()
}
