package hub

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

const (
	notifyFileVersion  = 1
	defaultNtfyURL     = "https://ntfy.sh"
	notifyQueueCap     = 256
	notifyTitleCap     = 1024
	notifyPromptCap    = 1024
	notifyDedupCap     = 2048
	notifyHTTPTimeout   = 10 * time.Second
	notifyFetchTimeout  = 2 * time.Second
	maxNotifyBodyLen    = 180
	maxNotifyContextLen = 48
)

var (
	ErrNotifyTopicRequired = errors.New("启用推送时需要填写 Topic")
	ErrNotifyTopicInvalid  = errors.New("Topic 只能包含字母、数字、下划线和短横线（1-128 字符）")
	ErrNotifyURLInvalid    = errors.New("ntfy 服务器地址不合法")
	ErrNotifyURLPrivate    = errors.New("自定义 ntfy 地址不能指向本机或内网地址")
	ErrNotifyTokenInvalid  = errors.New("Token 过长或包含非法字符")
)

// NotifyOptions holds deployment-level defaults for outbound push delivery.
// All fields are optional: when DefaultServerURL is empty, users without a
// custom serverUrl fall back to https://ntfy.sh.
type NotifyOptions struct {
	PublicURL        string       // CAPRI_PUBLIC_URL, e.g. https://agents.benins.cn
	DefaultServerURL string       // NTFY_DEFAULT_URL, may be an internal Docker/loopback URL
	DefaultPublicURL string       // NTFY_PUBLIC_URL, display hint for users when DefaultServerURL is internal
	DefaultToken     string       // NTFY_DEFAULT_TOKEN, used only with DefaultServerURL when user has no token
	HTTPClient       *http.Client // optional test seam; overrides both default and user HTTP clients
}

// NotifyEvents controls which event categories produce outbound notifications.
type NotifyEvents struct {
	ApprovalRequired bool `json:"approvalRequired"`
	TurnComplete     bool `json:"turnComplete"`
	Error            bool `json:"error"`
	TaskComplete     bool `json:"taskComplete"`
}

func defaultNotifyEvents() NotifyEvents {
	return NotifyEvents{
		ApprovalRequired: true,
		TurnComplete:     true,
		Error:            true,
		TaskComplete:     true,
	}
}

// NotifyConfig is one user's persisted notification config (shared between
// browser notifications and outbound ntfy push).
type NotifyConfig struct {
	Enabled         bool         `json:"enabled"`
	BrowserEnabled  bool         `json:"browserEnabled"`
	ServerURL       string       `json:"serverUrl,omitempty"`
	Topic           string       `json:"topic"`
	Token           string       `json:"token,omitempty"`
	SkipWhenViewing bool         `json:"skipWhenViewing"`
	Events          NotifyEvents `json:"events"`
}

// NotifyConfigView is the browser-facing representation (never exposes Token).
type NotifyConfigView struct {
	Enabled                 bool         `json:"enabled"`
	BrowserEnabled          bool         `json:"browserEnabled"`
	ServerURL               string       `json:"serverUrl"`
	Topic                   string       `json:"topic"`
	HasToken                bool         `json:"hasToken"`
	SkipWhenViewing         bool         `json:"skipWhenViewing"`
	Events                  NotifyEvents `json:"events"`
	DefaultServerURL        string       `json:"defaultServerUrl"`
	DefaultServerConfigured bool         `json:"defaultServerConfigured"`
}

// NotifyConfigUpdate is the PUT /api/notifications request payload.
// Token nil keeps the persisted token; empty string clears it.
type NotifyConfigUpdate struct {
	Enabled         bool          `json:"enabled"`
	BrowserEnabled  *bool         `json:"browserEnabled,omitempty"`
	ServerURL       string        `json:"serverUrl"`
	Topic           string        `json:"topic"`
	Token           *string       `json:"token,omitempty"`
	SkipWhenViewing *bool         `json:"skipWhenViewing,omitempty"`
	Events          *NotifyEvents `json:"events,omitempty"`
}

type notifyFileDoc struct {
	Version int                     `json:"version"`
	Owners  map[string]NotifyConfig `json:"owners"`
}

type notifyWorkItem struct {
	ownerID   string
	hostID    string
	hostName  string
	eventType string
	sessionID string
	promptID  string
	prompt    string
	raw       json.RawMessage
}

type ntfyMessage struct {
	Topic    string `json:"topic"`
	Title    string `json:"title,omitempty"`
	Message  string `json:"message"`
	Priority int    `json:"priority,omitempty"`
	Click    string `json:"click,omitempty"`
}

// ── configuration & persistence ───────────────────────────────────────

// ConfigureNotifications installs deployment-level ntfy defaults.
func (h *Hub) ConfigureNotifications(opts NotifyOptions) {
	opts.PublicURL = strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	opts.DefaultServerURL = strings.TrimRight(strings.TrimSpace(opts.DefaultServerURL), "/")
	opts.DefaultPublicURL = strings.TrimRight(strings.TrimSpace(opts.DefaultPublicURL), "/")
	opts.DefaultToken = strings.TrimSpace(opts.DefaultToken)
	h.mu.Lock()
	h.notifyOpts = opts
	h.mu.Unlock()
}

// StartNotifier starts the background notification worker until ctx ends.
func (h *Hub) StartNotifier(ctx context.Context) {
	h.notifyOnce.Do(func() {
		go h.runNotifyWorker(ctx)
	})
}

func (h *Hub) loadNotifyConfigs() {
	b, err := os.ReadFile(h.notifyFile)
	if err != nil {
		return
	}
	var doc notifyFileDoc
	if json.Unmarshal(b, &doc) != nil {
		log.Printf("[capri-hub] notify: ignoring unreadable %s", h.notifyFile)
		return
	}
	if h.notifyConfigs == nil {
		h.notifyConfigs = make(map[string]NotifyConfig)
	}
	for owner, cfg := range doc.Owners {
		owner = hostOwnerOrDefault(owner)
		h.notifyConfigs[owner] = cfg
	}
	h.recountNotifyEnabledLocked()
}

func (h *Hub) notifyPayloadLocked() ([]byte, bool) {
	if h.notifyFile == "" {
		return nil, false
	}
	doc := notifyFileDoc{
		Version: notifyFileVersion,
		Owners:  make(map[string]NotifyConfig, len(h.notifyConfigs)),
	}
	for owner, cfg := range h.notifyConfigs {
		doc.Owners[owner] = cfg
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, false
	}
	return b, true
}

func (h *Hub) persistNotifyNow() {
	h.notifyPersistMu.Lock()
	defer h.notifyPersistMu.Unlock()
	h.mu.Lock()
	payload, ok := h.notifyPayloadLocked()
	h.mu.Unlock()
	if !ok {
		return
	}
	if err := writeFileAtomic(h.notifyFile, payload); err != nil {
		log.Printf("[capri-hub] notify persist: %v", err)
	}
}

func (h *Hub) recountNotifyEnabledLocked() {
	var n int32
	for _, cfg := range h.notifyConfigs {
		if cfg.Enabled && cfg.Topic != "" {
			n++
		}
	}
	h.notifyEnabledCount.Store(n)
}

// hasNotifyEnabledLocked reports whether ownerID has outbound notifications enabled.
// Caller holds h.mu.
func (h *Hub) hasNotifyEnabledLocked(ownerID string) bool {
	cfg, ok := h.notifyConfigs[hostOwnerOrDefault(ownerID)]
	return ok && cfg.Enabled && cfg.Topic != ""
}

func (h *Hub) defaultDisplayServerLocked() (urlStr string, configured bool) {
	if h.notifyOpts.DefaultServerURL != "" {
		if h.notifyOpts.DefaultPublicURL != "" {
			return h.notifyOpts.DefaultPublicURL, true
		}
		if err := validateUserNotifyURL(h.notifyOpts.DefaultServerURL); err == nil {
			return h.notifyOpts.DefaultServerURL, true
		}
		return "", true
	}
	return defaultNtfyURL, false
}

func (h *Hub) notifyViewLocked(ownerID string) NotifyConfigView {
	owner := hostOwnerOrDefault(ownerID)
	cfg, ok := h.notifyConfigs[owner]
	if !ok {
		cfg = NotifyConfig{
			SkipWhenViewing: true,
			Events:          defaultNotifyEvents(),
		}
	}
	dispURL, configured := h.defaultDisplayServerLocked()
	return NotifyConfigView{
		Enabled:                 cfg.Enabled,
		BrowserEnabled:          cfg.BrowserEnabled,
		ServerURL:               cfg.ServerURL,
		Topic:                   cfg.Topic,
		HasToken:                cfg.Token != "",
		SkipWhenViewing:         cfg.SkipWhenViewing,
		Events:                  cfg.Events,
		DefaultServerURL:        dispURL,
		DefaultServerConfigured: configured,
	}
}

// NotifyConfigFor returns one owner's sanitized notification configuration.
func (h *Hub) NotifyConfigFor(ownerID string) NotifyConfigView {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.notifyViewLocked(ownerID)
}

func mergeNotifyUpdate(prev NotifyConfig, hadPrev bool, upd NotifyConfigUpdate) (NotifyConfig, error) {
	next := prev
	if !hadPrev {
		next.SkipWhenViewing = true
		next.Events = defaultNotifyEvents()
	}
	next.Enabled = upd.Enabled
	if upd.BrowserEnabled != nil {
		next.BrowserEnabled = *upd.BrowserEnabled
	}
	next.ServerURL = strings.TrimRight(strings.TrimSpace(upd.ServerURL), "/")
	next.Topic = strings.TrimSpace(upd.Topic)
	if upd.SkipWhenViewing != nil {
		next.SkipWhenViewing = *upd.SkipWhenViewing
	}
	if upd.Events != nil {
		next.Events = *upd.Events
	}
	if upd.Token != nil {
		tok := strings.TrimSpace(*upd.Token)
		if len(tok) > 512 || strings.ContainsAny(tok, "\r\n") {
			return NotifyConfig{}, ErrNotifyTokenInvalid
		}
		next.Token = tok
	}
	if next.ServerURL != "" {
		if err := validateUserNotifyURL(next.ServerURL); err != nil {
			return NotifyConfig{}, err
		}
	}
	if next.Topic != "" {
		if !validNtfyTopic(next.Topic) {
			return NotifyConfig{}, ErrNotifyTopicInvalid
		}
	} else if next.Enabled {
		return NotifyConfig{}, ErrNotifyTopicRequired
	}
	return next, nil
}

// SetNotifyConfigFor updates and persists one owner's notification config.
// When push transitions between enabled and disabled, attached hosts of that
// owner receive an updated audience snapshot immediately so event uploads wake
// or pause without waiting for a browser to connect.
func (h *Hub) SetNotifyConfigFor(ownerID string, upd NotifyConfigUpdate) (NotifyConfigView, error) {
	owner := hostOwnerOrDefault(ownerID)
	h.mu.Lock()
	prev, hadPrev := h.notifyConfigs[owner]
	next, err := mergeNotifyUpdate(prev, hadPrev, upd)
	if err != nil {
		h.mu.Unlock()
		return NotifyConfigView{}, err
	}
	wasEnabled := prev.Enabled && prev.Topic != ""
	nowEnabled := next.Enabled && next.Topic != ""
	if h.notifyConfigs == nil {
		h.notifyConfigs = make(map[string]NotifyConfig)
	}
	h.notifyConfigs[owner] = next
	h.recountNotifyEnabledLocked()
	view := h.notifyViewLocked(owner)
	h.mu.Unlock()

	h.persistNotifyNow()
	if wasEnabled != nowEnabled {
		h.notifyAudience()
	}
	return view, nil
}

// TestNotifyFor sends a synchronous test notification to verify the user's
// ntfy setup. When override is non-nil it validates and tests the override
// (reusing the persisted token when override.Token is nil) without saving it.
func (h *Hub) TestNotifyFor(ctx context.Context, ownerID string, override *NotifyConfigUpdate) error {
	owner := hostOwnerOrDefault(ownerID)
	h.mu.Lock()
	prev, hadPrev := h.notifyConfigs[owner]
	opts := h.notifyOpts
	h.mu.Unlock()

	cfg := prev
	if override != nil {
		testUpd := *override
		// Allow testing even when the toggle is currently off.
		testUpd.Enabled = true
		merged, err := mergeNotifyUpdate(prev, hadPrev, testUpd)
		if err != nil {
			return err
		}
		cfg = merged
	} else {
		if cfg.Topic == "" {
			return ErrNotifyTopicRequired
		}
		if !validNtfyTopic(cfg.Topic) {
			return ErrNotifyTopicInvalid
		}
		if cfg.ServerURL != "" {
			if err := validateUserNotifyURL(cfg.ServerURL); err != nil {
				return err
			}
		}
	}

	targetURL, token, userProvided := resolveNtfyTarget(cfg, opts)
	msg := ntfyMessage{
		Topic:    cfg.Topic,
		Title:    "Capri 测试通知",
		Message:  "推送配置已生效，后续审批和完成提醒会发到这里。",
		Priority: 3,
		Click:    opts.PublicURL,
	}
	return h.publishNtfy(ctx, targetURL, token, userProvided, opts.HTTPClient, msg)
}

// ── validation & SSRF guard ───────────────────────────────────────────

func validNtfyTopic(topic string) bool {
	if len(topic) == 0 || len(topic) > 128 {
		return false
	}
	for i := 0; i < len(topic); i++ {
		c := topic[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validateUserNotifyURL(raw string) error {
	if len(raw) > 512 {
		return ErrNotifyURLInvalid
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ErrNotifyURLInvalid
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ErrNotifyURLInvalid
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ErrNotifyURLInvalid
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return ErrNotifyURLInvalid
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return ErrNotifyURLPrivate
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedNotifyIP(addr) {
			return ErrNotifyURLPrivate
		}
	}
	return nil
}

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

func isBlockedNotifyIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() {
		return true
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) {
		return true
	}
	return false
}

func newSafeUserHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				addr, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok || isBlockedNotifyIP(addr) {
					return nil, ErrNotifyURLPrivate
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = ErrNotifyURLInvalid
			}
			return nil, lastErr
		},
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   notifyHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newDefaultNotifyHTTPClient() *http.Client {
	return &http.Client{
		Timeout: notifyHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func resolveNtfyTarget(cfg NotifyConfig, opts NotifyOptions) (serverURL, token string, userProvided bool) {
	if cfg.ServerURL != "" {
		return cfg.ServerURL, cfg.Token, true
	}
	if opts.DefaultServerURL != "" {
		tok := cfg.Token
		if tok == "" {
			tok = opts.DefaultToken
		}
		return opts.DefaultServerURL, tok, false
	}
	return defaultNtfyURL, cfg.Token, false
}

func (h *Hub) publishNtfy(ctx context.Context, serverURL, token string, userProvided bool, overrideClient *http.Client, msg ntfyMessage) error {
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(serverURL, "/") + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := overrideClient
	if client == nil {
		if userProvided {
			client = h.safeNotifyClient
		} else {
			client = h.defaultNotifyClient
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	detail := strings.TrimSpace(string(body))
	if detail == "" {
		return fmt.Errorf("ntfy 返回 HTTP %d", resp.StatusCode)
	}
	return fmt.Errorf("ntfy 返回 HTTP %d: %s", resp.StatusCode, detail)
}

// ── event ingestion & async worker ────────────────────────────────────

func notifyInterestingEvent(evType string) bool {
	switch evType {
	case "client_request", "turn_completed", "done", "error", "task_completed",
		"session_info", "sessions_changed", "user_message", "user_chunk":
		return true
	default:
		return false
	}
}

// noteRelayedPrompt caches the user prompt text from a relayed POST /api/prompt
// so turn-completed notifications can display the exact prompt for that turn
// without an extra host round-trip. Never blocks the relay caller.
func (h *Hub) noteRelayedPrompt(hostID string, body json.RawMessage) {
	if h.notifyEnabledCount.Load() == 0 || h.notifyCh == nil || len(body) == 0 {
		return
	}
	h.mu.Lock()
	hs := h.hosts[hostID]
	enabled := hs != nil && h.hasNotifyEnabledLocked(hs.ownerID)
	h.mu.Unlock()
	if !enabled {
		return
	}
	sid, promptID, text := extractPromptFromBody(body)
	if sid == "" || text == "" {
		return
	}
	select {
	case h.notifyCh <- notifyWorkItem{
		hostID:    hostID,
		eventType: "prompt_recorded",
		sessionID: sid,
		promptID:  promptID,
		prompt:    text,
	}:
	default:
	}
}

func extractPromptFromBody(body json.RawMessage) (sessionID, promptID, text string) {
	var p struct {
		SessionID string `json:"sessionId"`
		PromptID  string `json:"promptId"`
		Text      string `json:"text"`
		Blocks    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"blocks"`
		Meta struct {
			PromptID   string `json:"promptId"`
			PromptIDSn string `json:"prompt_id"`
		} `json:"meta"`
	}
	if json.Unmarshal(body, &p) != nil {
		return "", "", ""
	}
	sessionID = strings.TrimSpace(p.SessionID)
	promptID = cmp.Or(strings.TrimSpace(p.Meta.PromptID), strings.TrimSpace(p.Meta.PromptIDSn), strings.TrimSpace(p.PromptID))
	var parts []string
	hasImage := false
	for _, b := range p.Blocks {
		switch b.Type {
		case "", "text":
			if t := strings.TrimSpace(b.Text); t != "" {
				parts = append(parts, t)
			}
		case "image":
			hasImage = true
		}
	}
	if len(parts) > 0 {
		text = strings.Join(parts, " ")
	} else if t := strings.TrimSpace(p.Text); t != "" {
		text = t
	} else if hasImage {
		text = "[图片]"
	}
	return sessionID, promptID, truncateNotifyText(text)
}

// enqueueNotifyBatch queues notification-relevant events outside h.mu.
// Never blocks: a full queue drops the item rather than stalling host ingest.
func (h *Hub) enqueueNotifyBatch(ownerID, hostID, hostName string, events []Event, raws []json.RawMessage) {
	if h.notifyEnabledCount.Load() == 0 || h.notifyCh == nil {
		return
	}
	owner := hostOwnerOrDefault(ownerID)
	h.mu.Lock()
	enabled := h.hasNotifyEnabledLocked(owner)
	h.mu.Unlock()
	if !enabled {
		return
	}
	for i, ev := range events {
		evType, _ := ev["type"].(string)
		if !notifyInterestingEvent(evType) {
			continue
		}
		item := notifyWorkItem{
			ownerID:   owner,
			hostID:    hostID,
			hostName:  hostName,
			eventType: evType,
			sessionID: eventSessionID(ev),
			raw:       raws[i],
		}
		select {
		case h.notifyCh <- item:
		default:
			Verbosef("[capri-hub] notify queue full; dropping %s for host=%s", evType, hostID)
		}
	}
}

type sessionNotifyMeta struct {
	title string
	cwd   string
}

type cachedPrompt struct {
	text          string
	authoritative bool
}

type lastPromptEntry struct {
	promptID  string
	text      string
	chunkOpen bool
}

type notifyWorkerState struct {
	sessions        map[string]sessionNotifyMeta
	sessionOrder    []string
	promptByID      map[string]cachedPrompt
	promptByIDOrder []string
	lastPrompt      map[string]lastPromptEntry
	lastPromptOrder []string
	dedup           map[string]time.Time
}

func newNotifyWorkerState() *notifyWorkerState {
	return &notifyWorkerState{
		sessions:   make(map[string]sessionNotifyMeta, 64),
		promptByID: make(map[string]cachedPrompt, 128),
		lastPrompt: make(map[string]lastPromptEntry, 64),
		dedup:      make(map[string]time.Time, 128),
	}
}

func (st *notifyWorkerState) setSessionMeta(hostID, sessionID, title, cwd string) {
	if hostID == "" || sessionID == "" {
		return
	}
	title = strings.TrimSpace(title)
	cwd = strings.TrimSpace(cwd)
	if title == "" && cwd == "" {
		return
	}
	key := hostID + "\x00" + sessionID
	cur, exists := st.sessions[key]
	if !exists {
		if len(st.sessionOrder) >= notifyTitleCap {
			old := st.sessionOrder[0]
			st.sessionOrder = st.sessionOrder[1:]
			delete(st.sessions, old)
		}
		st.sessionOrder = append(st.sessionOrder, key)
	}
	if title != "" {
		cur.title = title
	}
	if cwd != "" {
		cur.cwd = cwd
	}
	st.sessions[key] = cur
}

func (st *notifyWorkerState) getSessionMeta(hostID, sessionID string) sessionNotifyMeta {
	if hostID == "" || sessionID == "" {
		return sessionNotifyMeta{}
	}
	return st.sessions[hostID+"\x00"+sessionID]
}

func (st *notifyWorkerState) setPrompt(hostID, sessionID, promptID, text string, authoritative bool) {
	text = truncateNotifyText(text)
	if hostID == "" || sessionID == "" || text == "" {
		return
	}
	skey := hostID + "\x00" + sessionID
	if _, exists := st.lastPrompt[skey]; !exists {
		if len(st.lastPromptOrder) >= notifyPromptCap {
			old := st.lastPromptOrder[0]
			st.lastPromptOrder = st.lastPromptOrder[1:]
			delete(st.lastPrompt, old)
		}
		st.lastPromptOrder = append(st.lastPromptOrder, skey)
	}
	st.lastPrompt[skey] = lastPromptEntry{promptID: promptID, text: text}

	if promptID != "" {
		pkey := skey + "\x00" + promptID
		if _, exists := st.promptByID[pkey]; !exists {
			if len(st.promptByIDOrder) >= notifyPromptCap {
				old := st.promptByIDOrder[0]
				st.promptByIDOrder = st.promptByIDOrder[1:]
				delete(st.promptByID, old)
			}
			st.promptByIDOrder = append(st.promptByIDOrder, pkey)
		}
		st.promptByID[pkey] = cachedPrompt{text: text, authoritative: authoritative}
	}
}

func (st *notifyWorkerState) appendChunkPrompt(hostID, sessionID, promptID, text string) {
	text = truncateNotifyText(text)
	if hostID == "" || sessionID == "" || text == "" {
		return
	}
	skey := hostID + "\x00" + sessionID
	if promptID != "" {
		pkey := skey + "\x00" + promptID
		if cur, ok := st.promptByID[pkey]; ok {
			if cur.authoritative {
				return
			}
			text = truncateNotifyText(cur.text + " " + text)
		}
		st.setPrompt(hostID, sessionID, promptID, text, false)
		ent := st.lastPrompt[skey]
		ent.chunkOpen = true
		st.lastPrompt[skey] = ent
		return
	}
	if cur, ok := st.lastPrompt[skey]; ok && cur.chunkOpen && cur.promptID == "" {
		text = truncateNotifyText(cur.text + " " + text)
	}
	st.setPrompt(hostID, sessionID, "", text, false)
	ent := st.lastPrompt[skey]
	ent.chunkOpen = true
	st.lastPrompt[skey] = ent
}

func (st *notifyWorkerState) closeChunkPrompt(hostID, sessionID string) {
	if hostID == "" || sessionID == "" {
		return
	}
	skey := hostID + "\x00" + sessionID
	if ent, ok := st.lastPrompt[skey]; ok && ent.chunkOpen {
		ent.chunkOpen = false
		st.lastPrompt[skey] = ent
	}
}

func (st *notifyWorkerState) getPromptByID(hostID, sessionID, promptID string) string {
	if hostID == "" || sessionID == "" || promptID == "" {
		return ""
	}
	return st.promptByID[hostID+"\x00"+sessionID+"\x00"+promptID].text
}

// getLastPrompt returns the cached last prompt only when it can plausibly
// belong to promptID: if promptID is non-empty and lastPrompt was recorded for
// a DIFFERENT promptID, return empty rather than leaking an earlier turn's prompt.
func (st *notifyWorkerState) getLastPrompt(hostID, sessionID, promptID string) string {
	if hostID == "" || sessionID == "" {
		return ""
	}
	ent, ok := st.lastPrompt[hostID+"\x00"+sessionID]
	if !ok || ent.text == "" {
		return ""
	}
	if promptID != "" && ent.promptID != "" && ent.promptID != promptID {
		return ""
	}
	return ent.text
}

func (st *notifyWorkerState) seenRecent(key string, ttl time.Duration, now time.Time) bool {
	if key == "" {
		return false
	}
	if exp, ok := st.dedup[key]; ok && now.Before(exp) {
		return true
	}
	if len(st.dedup) >= notifyDedupCap {
		for k, exp := range st.dedup {
			if !now.Before(exp) {
				delete(st.dedup, k)
			}
		}
		if len(st.dedup) >= notifyDedupCap {
			clear(st.dedup)
		}
	}
	st.dedup[key] = now.Add(ttl)
	return false
}

func (st *notifyWorkerState) markRecent(key string, ttl time.Duration, now time.Time) {
	if key == "" {
		return
	}
	st.dedup[key] = now.Add(ttl)
}

func (h *Hub) runNotifyWorker(ctx context.Context) {
	st := newNotifyWorkerState()
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-h.notifyCh:
			h.processNotifyItem(ctx, st, item)
		}
	}
}

func (h *Hub) processNotifyItem(ctx context.Context, st *notifyWorkerState, item notifyWorkItem) {
	switch item.eventType {
	case "prompt_recorded":
		st.setPrompt(item.hostID, item.sessionID, item.promptID, item.prompt, true)
		return
	case "user_message":
		var p struct {
			SessionID string `json:"sessionId"`
			PromptID  string `json:"promptId"`
			Text      string `json:"text"`
		}
		if json.Unmarshal(item.raw, &p) == nil {
			st.setPrompt(item.hostID, cmp.Or(p.SessionID, item.sessionID), p.PromptID, p.Text, true)
		}
		return
	case "user_chunk":
		var p struct {
			SessionID          string `json:"sessionId"`
			PromptID           string `json:"promptId"`
			Text               string `json:"text"`
			DisplayText        string `json:"displayText"`
			HideFromScrollback bool   `json:"hideFromScrollback"`
			Meta               struct {
				PromptID   string `json:"promptId"`
				PromptIDSn string `json:"prompt_id"`
			} `json:"meta"`
		}
		if json.Unmarshal(item.raw, &p) == nil && !p.HideFromScrollback {
			sid := cmp.Or(p.SessionID, item.sessionID)
			pid := cmp.Or(strings.TrimSpace(p.PromptID), strings.TrimSpace(p.Meta.PromptID), strings.TrimSpace(p.Meta.PromptIDSn))
			text := cmp.Or(strings.TrimSpace(p.DisplayText), strings.TrimSpace(p.Text))
			st.appendChunkPrompt(item.hostID, sid, pid, text)
		}
		return
	case "session_info":
		var p struct {
			SessionID string `json:"sessionId"`
			Title     string `json:"title"`
			Cwd       string `json:"cwd"`
		}
		if json.Unmarshal(item.raw, &p) == nil {
			st.setSessionMeta(item.hostID, cmp.Or(p.SessionID, item.sessionID), p.Title, p.Cwd)
		}
		return
	case "sessions_changed":
		var p struct {
			Params struct {
				Upserted []struct {
					SessionID string `json:"sessionId"`
					Title     string `json:"title"`
					Cwd       string `json:"cwd"`
				} `json:"upserted"`
			} `json:"params"`
		}
		if json.Unmarshal(item.raw, &p) == nil {
			for _, row := range p.Params.Upserted {
				st.setSessionMeta(item.hostID, row.SessionID, row.Title, row.Cwd)
			}
		}
		return
	}

	if item.eventType == "turn_completed" || item.eventType == "done" {
		var p struct {
			SessionID  string `json:"sessionId"`
			PromptID   string `json:"promptId"`
			PromptText string `json:"promptText"`
			Update     struct {
				PromptID string `json:"prompt_id"`
			} `json:"update"`
		}
		if json.Unmarshal(item.raw, &p) == nil {
			sid := cmp.Or(p.SessionID, item.sessionID)
			st.closeChunkPrompt(item.hostID, sid)
			if strings.TrimSpace(p.PromptText) != "" {
				st.setPrompt(item.hostID, sid, cmp.Or(p.PromptID, p.Update.PromptID), p.PromptText, true)
			}
		}
	}

	h.mu.Lock()
	cfg, ok := h.notifyConfigs[item.ownerID]
	opts := h.notifyOpts
	h.mu.Unlock()
	if !ok || !cfg.Enabled || cfg.Topic == "" {
		return
	}

	// 浏览器处于焦点时始终不发 ntfy（无论当前打开的是哪个会话或 Host）。
	if h.isOwnerBrowserFocused(item.ownerID) {
		return
	}
	// 兼容尚未上报 presence 的旧前端：开启免打扰且正在查看同一会话时抑制。
	if cfg.SkipWhenViewing && item.sessionID != "" && h.isOwnerViewingSession(item.ownerID, item.hostID, item.sessionID) {
		return
	}

	var fetchedPrompt string
	if item.sessionID != "" {
		fetchedPrompt = h.enrichNotifyContext(ctx, st, item)
	}

	msg, send := buildNotifyMessage(st, cfg, opts, item, fetchedPrompt, time.Now())
	if !send {
		return
	}

	targetURL, token, userProvided := resolveNtfyTarget(cfg, opts)
	pubCtx, cancel := context.WithTimeout(ctx, notifyHTTPTimeout)
	defer cancel()
	if err := h.publishNtfy(pubCtx, targetURL, token, userProvided, opts.HTTPClient, msg); err != nil {
		log.Printf("[capri-hub] notify push failed (owner=%s host=%s type=%s): %v",
			item.ownerID, item.hostID, item.eventType, err)
	}
}

func (h *Hub) isHostAttached(hostID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	hs := h.hosts[hostID]
	return hs != nil && hs.session != nil && hs.session.transport != nil
}

// enrichNotifyContext fills missing session title/cwd (and the latest user
// prompt for turn completions not already matched by promptId) via lightweight
// read-only relays to the host. Best-effort with a short timeout.
func (h *Hub) enrichNotifyContext(ctx context.Context, st *notifyWorkerState, item notifyWorkItem) string {
	if !h.isHostAttached(item.hostID) {
		return ""
	}
	meta := st.getSessionMeta(item.hostID, item.sessionID)
	needPrompt := false
	var promptID string
	if item.eventType == "turn_completed" || item.eventType == "done" {
		var p struct {
			PromptID   string `json:"promptId"`
			PromptText string `json:"promptText"`
			StopReason string `json:"stopReason"`
			Update     struct {
				PromptID   string `json:"prompt_id"`
				StopReason string `json:"stop_reason"`
			} `json:"update"`
		}
		_ = json.Unmarshal(item.raw, &p)
		reason := strings.ToLower(cmp.Or(p.StopReason, p.Update.StopReason))
		if reason != "cancelled" && reason != "canceled" && reason != "abort" && reason != "aborted" &&
			reason != "error" && reason != "failed" && reason != "rate_limit" {
			promptID = cmp.Or(p.PromptID, p.Update.PromptID)
			needPrompt = strings.TrimSpace(p.PromptText) == "" && st.getPromptByID(item.hostID, item.sessionID, promptID) == ""
		}
	}
	if meta.cwd != "" && meta.title != "" && !needPrompt {
		return ""
	}

	fetchCtx, cancel := context.WithTimeout(ctx, notifyFetchTimeout)
	defer cancel()

	if meta.cwd == "" || meta.title == "" {
		if resp, err := h.Dispatch(fetchCtx, item.hostID, http.MethodPost, capri.ListPath, json.RawMessage(`{}`)); err == nil && resp.Status == 200 {
			var list struct {
				Sessions []struct {
					SessionID string `json:"sessionId"`
					Title     string `json:"title"`
					Cwd       string `json:"cwd"`
				} `json:"sessions"`
			}
			if json.Unmarshal(resp.Body, &list) == nil {
				for _, row := range list.Sessions {
					st.setSessionMeta(item.hostID, row.SessionID, row.Title, row.Cwd)
				}
				meta = st.getSessionMeta(item.hostID, item.sessionID)
			}
		}
	}

	if !needPrompt || meta.cwd == "" {
		return ""
	}
	reqBody, _ := json.Marshal(capri.UpdatesRequest{
		Target:             capri.Target{SessionID: item.sessionID, Cwd: meta.cwd},
		SessionUpdatesOpts: capri.SessionUpdatesOpts{Detail: capri.DetailMeta},
	})
	resp, err := h.Dispatch(fetchCtx, item.hostID, http.MethodPost, capri.UpdatesPath, reqBody)
	if err != nil || resp.Status != 200 {
		return ""
	}
	var page struct {
		PromptPreviews []string `json:"promptPreviews"`
	}
	if json.Unmarshal(resp.Body, &page) != nil {
		return ""
	}
	for i := len(page.PromptPreviews) - 1; i >= 0; i-- {
		if t := truncateNotifyText(page.PromptPreviews[i]); t != "" {
			return t
		}
	}
	return ""
}

// isOwnerBrowserFocused reports whether any non-guest browser tab belonging to
// ownerID currently has focus. When the browser is focused, ntfy pushes are
// suppressed regardless of which host or session is open.
func (h *Hub) isOwnerBrowserFocused(ownerID string) bool {
	cur := h.subs.Load()
	if cur == nil {
		return false
	}
	owner := hostOwnerOrDefault(ownerID)
	for _, s := range *cur {
		if s.guest {
			continue
		}
		if owner == "root" {
			if s.role != "admin" && s.role != "" {
				continue
			}
		} else if s.role != "user" || s.userID != owner {
			continue
		}
		if s.presenceDeclared.Load() && s.focused.Load() {
			return true
		}
	}
	return false
}

func (h *Hub) isOwnerViewingSession(ownerID, hostID, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	cur := h.subs.Load()
	if cur == nil {
		return false
	}
	owner := hostOwnerOrDefault(ownerID)
	for _, s := range *cur {
		if s.guest {
			continue
		}
		if owner == "root" {
			if s.role != "admin" && s.role != "" {
				continue
			}
		} else if s.role != "user" || s.userID != owner {
			continue
		}
		// Clients that report presence are already decided by isOwnerBrowserFocused.
		if s.presenceDeclared.Load() {
			continue
		}
		if !s.watches(hostID) || !s.viewDeclared.Load() {
			continue
		}
		if sid, _ := s.session.Load().(string); sid != sessionID {
			continue
		}
		return true
	}
	return false
}

func formatHostContext(hostName, hostID, cwd string) string {
	hostLabel := cmp.Or(strings.TrimSpace(hostName), hostID)
	if dir := repoBaseName(cwd); dir != "" {
		return hostLabel + " · " + dir
	}
	return hostLabel
}

func repoBaseName(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	cwd = strings.TrimRight(cwd, `/\`)
	if cwd == "" {
		return ""
	}
	if i := strings.LastIndexAny(cwd, `/\`); i >= 0 {
		return strings.TrimSpace(cwd[i+1:])
	}
	return cwd
}

func buildNotifyMessage(st *notifyWorkerState, cfg NotifyConfig, opts NotifyOptions, item notifyWorkItem, fetchedPrompt string, now time.Time) (ntfyMessage, bool) {
	meta := st.getSessionMeta(item.hostID, item.sessionID)
	hostLabel := formatHostContext(item.hostName, item.hostID, meta.cwd)
	sessionTitle := meta.title
	click := buildSessionClickURL(opts.PublicURL, item.hostID, item.sessionID)
	refreshSession := func(sid string) {
		if sid != "" && sid != item.sessionID {
			meta = st.getSessionMeta(item.hostID, sid)
			hostLabel = formatHostContext(item.hostName, item.hostID, meta.cwd)
			sessionTitle = meta.title
			click = buildSessionClickURL(opts.PublicURL, item.hostID, sid)
		}
	}

	switch item.eventType {
	case "client_request":
		if !cfg.Events.ApprovalRequired {
			return ntfyMessage{}, false
		}
		var p struct {
			RequestID       string         `json:"requestId"`
			SessionID       string         `json:"sessionId"`
			InteractionKind string         `json:"interactionKind"`
			Method          string         `json:"method"`
			Params          map[string]any `json:"params"`
		}
		_ = json.Unmarshal(item.raw, &p)
		sid := cmp.Or(p.SessionID, item.sessionID)
		refreshSession(sid)
		if p.RequestID != "" && st.seenRecent("req:"+item.hostID+"\x00"+sid+"\x00"+p.RequestID, 10*time.Minute, now) {
			return ntfyMessage{}, false
		}
		title := hostLabel + " " + clientRequestTitleSuffix(p.InteractionKind)
		detail := describeClientRequest(p.InteractionKind, p.Params)
		ctxPrefix, ctxText := secondaryPromptOrSession(st.getLastPrompt(item.hostID, sid, ""), sessionTitle)
		body := formatNotifyBody(detail, ctxPrefix, ctxText)
		return ntfyMessage{
			Topic:    cfg.Topic,
			Title:    title,
			Message:  body,
			Priority: 4,
			Click:    click,
		}, true

	case "turn_completed", "done":
		var p struct {
			SessionID   string `json:"sessionId"`
			PromptID    string `json:"promptId"`
			PromptText  string `json:"promptText"`
			StopReason  string `json:"stopReason"`
			AgentResult string `json:"agentResult"`
			Update      struct {
				StopReason  string `json:"stop_reason"`
				PromptID    string `json:"prompt_id"`
				AgentResult string `json:"agent_result"`
			} `json:"update"`
		}
		_ = json.Unmarshal(item.raw, &p)
		sid := cmp.Or(p.SessionID, item.sessionID)
		refreshSession(sid)
		reason := strings.ToLower(cmp.Or(p.StopReason, p.Update.StopReason))
		if reason == "cancelled" || reason == "canceled" || reason == "abort" || reason == "aborted" {
			return ntfyMessage{}, false
		}
		promptID := cmp.Or(p.PromptID, p.Update.PromptID)
		turnPrompt := cmp.Or(
			truncateNotifyText(p.PromptText),
			st.getPromptByID(item.hostID, sid, promptID),
			fetchedPrompt,
			st.getLastPrompt(item.hostID, sid, promptID),
		)
		isErr := reason == "error" || reason == "failed" || reason == "rate_limit"
		if isErr {
			if !cfg.Events.Error {
				return ntfyMessage{}, false
			}
			if st.seenRecent("err-s:"+item.hostID+"\x00"+sid, 5*time.Second, now) {
				return ntfyMessage{}, false
			}
			if promptID != "" && st.seenRecent("turn:"+item.hostID+"\x00"+sid+"\x00"+promptID, 10*time.Minute, now) {
				return ntfyMessage{}, false
			}
			detail := truncateNotifyText(cmp.Or(p.AgentResult, p.Update.AgentResult, "执行异常结束（"+reason+"）"))
			ctxPrefix, ctxText := secondaryPromptOrSession(turnPrompt, sessionTitle)
			return ntfyMessage{
				Topic:    cfg.Topic,
				Title:    hostLabel + " 执行出错",
				Message:  formatNotifyBody(detail, ctxPrefix, ctxText),
				Priority: 4,
				Click:    click,
			}, true
		}
		if !cfg.Events.TurnComplete {
			return ntfyMessage{}, false
		}
		if promptID != "" {
			if st.seenRecent("turn:"+item.hostID+"\x00"+sid+"\x00"+promptID, 10*time.Minute, now) {
				return ntfyMessage{}, false
			}
			// Suppress a paired done/turn_completed missing promptId without
			// dropping a distinct fast follow-up turn with a new promptId.
			st.markRecent("turn-s:"+item.hostID+"\x00"+sid, 5*time.Second, now)
		} else if st.seenRecent("turn-s:"+item.hostID+"\x00"+sid, 5*time.Second, now) {
			return ntfyMessage{}, false
		}
		detail := truncateNotifyText(cmp.Or(turnPrompt, p.AgentResult, p.Update.AgentResult, "回合已完成"))
		return ntfyMessage{
			Topic:    cfg.Topic,
			Title:    hostLabel + " 已完成",
			Message:  formatNotifyBody(detail, "会话：", sessionTitle),
			Priority: 3,
			Click:    click,
		}, true

	case "error":
		if !cfg.Events.Error {
			return ntfyMessage{}, false
		}
		var p struct {
			SessionID string `json:"sessionId"`
			PromptID  string `json:"promptId"`
			Message   string `json:"message"`
		}
		_ = json.Unmarshal(item.raw, &p)
		sid := cmp.Or(p.SessionID, item.sessionID)
		refreshSession(sid)
		msgText := truncateNotifyText(cmp.Or(p.Message, "Agent 发生错误"))
		if st.seenRecent("err:"+item.hostID+"\x00"+sid+"\x00"+msgText, 10*time.Second, now) {
			return ntfyMessage{}, false
		}
		// Prevent a paired turn_completed/done(stopReason=error) right after
		// from firing a duplicate alert for the same turn.
		st.markRecent("err-s:"+item.hostID+"\x00"+sid, 5*time.Second, now)
		turnPrompt := cmp.Or(st.getPromptByID(item.hostID, sid, p.PromptID), st.getLastPrompt(item.hostID, sid, p.PromptID))
		ctxPrefix, ctxText := secondaryPromptOrSession(turnPrompt, sessionTitle)
		return ntfyMessage{
			Topic:    cfg.Topic,
			Title:    hostLabel + " 执行出错",
			Message:  formatNotifyBody(msgText, ctxPrefix, ctxText),
			Priority: 4,
			Click:    click,
		}, true

	case "task_completed":
		if !cfg.Events.TaskComplete {
			return ntfyMessage{}, false
		}
		var p struct {
			SessionID string `json:"sessionId"`
			TaskID    string `json:"taskId"`
			Title     string `json:"title"`
			Command   string `json:"command"`
			Failed    bool   `json:"failed"`
			Update    struct {
				TaskID  string `json:"task_id"`
				ID      string `json:"id"`
				Title   string `json:"title"`
				Command string `json:"command"`
				Status  string `json:"status"`
				Failed  bool   `json:"failed"`
			} `json:"update"`
		}
		_ = json.Unmarshal(item.raw, &p)
		sid := cmp.Or(p.SessionID, item.sessionID)
		refreshSession(sid)
		taskID := cmp.Or(p.TaskID, p.Update.TaskID, p.Update.ID)
		if taskID != "" && st.seenRecent("task:"+item.hostID+"\x00"+sid+"\x00"+taskID, 10*time.Minute, now) {
			return ntfyMessage{}, false
		}
		failed := p.Failed || p.Update.Failed || strings.EqualFold(p.Update.Status, "failed")
		title := hostLabel + " 后台任务完成"
		prio := 3
		if failed {
			title = hostLabel + " 后台任务失败"
			prio = 4
		}
		detail := truncateNotifyText(cmp.Or(p.Title, p.Update.Title, p.Command, p.Update.Command, "请查看任务输出"))
		return ntfyMessage{
			Topic:    cfg.Topic,
			Title:    title,
			Message:  formatNotifyBody(detail, "会话：", sessionTitle),
			Priority: prio,
			Click:    click,
		}, true
	}
	return ntfyMessage{}, false
}

func clientRequestTitleSuffix(kind string) string {
	switch kind {
	case "plan":
		return "方案待确认"
	case "diff_review":
		return "改动待审查"
	case "ask_user_question", "question", "questions", "select", "input", "editor":
		return "需要回复"
	default:
		return "需要审批"
	}
}

func secondaryPromptOrSession(turnPrompt, sessionTitle string) (prefix, text string) {
	if strings.TrimSpace(turnPrompt) != "" {
		return "当前：", turnPrompt
	}
	if strings.TrimSpace(sessionTitle) != "" {
		return "会话：", sessionTitle
	}
	return "", ""
}

func buildSessionClickURL(publicURL, hostID, sessionID string) string {
	base := strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if base == "" {
		return ""
	}
	q := url.Values{}
	if hostID != "" {
		q.Set("host", hostID)
	}
	if sessionID != "" {
		q.Set("session", sessionID)
	}
	if len(q) == 0 {
		return base
	}
	return base + "/?" + q.Encode()
}

func describeToolCall(tc map[string]any) string {
	title, _ := tc["title"].(string)
	title = strings.TrimSpace(title)
	rawInput, _ := tc["rawInput"].(map[string]any)
	var hint string
	if rawInput != nil {
		for _, k := range []string{"command", "cmd", "path", "file_path", "filePath", "url"} {
			if v, _ := rawInput[k].(string); strings.TrimSpace(v) != "" {
				hint = strings.TrimSpace(v)
				break
			}
		}
	}
	switch {
	case title != "" && hint != "":
		if strings.Contains(title, hint) {
			return truncateNotifyText(title)
		}
		return truncateNotifyText(title + ": " + hint)
	case title != "":
		return truncateNotifyText(title)
	case hint != "":
		return truncateNotifyText(hint)
	default:
		return ""
	}
}

func describeClientRequest(kind string, params map[string]any) string {
	if params != nil {
		if tc, ok := params["toolCall"].(map[string]any); ok {
			if desc := describeToolCall(tc); desc != "" {
				return desc
			}
		}
		if qs, ok := params["questions"].([]any); ok && len(qs) > 0 {
			if first, ok := qs[0].(map[string]any); ok {
				if q, _ := first["question"].(string); strings.TrimSpace(q) != "" {
					return truncateNotifyText(q)
				}
			}
		}
		for _, k := range []string{"title", "message", "prompt"} {
			if msg, _ := params[k].(string); strings.TrimSpace(msg) != "" {
				return truncateNotifyText(msg)
			}
		}
		if opts, ok := params["options"].([]any); ok && len(opts) > 0 {
			var names []string
			for _, raw := range opts {
				m, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				name, _ := m["name"].(string)
				if name == "" {
					name, _ = m["label"].(string)
				}
				if strings.TrimSpace(name) != "" {
					names = append(names, strings.TrimSpace(name))
				}
				if len(names) >= 2 {
					break
				}
			}
			if len(names) > 0 {
				return truncateNotifyText(strings.Join(names, " / "))
			}
		}
	}
	switch kind {
	case "plan":
		return "请查看待确认的执行方案"
	case "diff_review":
		return "请审查待确认的代码改动"
	case "ask_user_question", "question", "questions", "select", "input", "editor":
		return "请查看待回复的问题"
	default:
		return "请查看待审批请求"
	}
}

func isRedundantContext(primary, ctx string) bool {
	p := strings.TrimSuffix(primary, "…")
	c := strings.TrimSuffix(ctx, "…")
	if p == "" || c == "" {
		return true
	}
	return p == c || strings.HasPrefix(p, c) || strings.HasPrefix(c, p)
}

// formatNotifyBody puts the actionable detail on line 1 (e.g. this turn's
// prompt, approval command, error message, task title) and appends a concise
// context line only when it adds non-redundant information.
func formatNotifyBody(primary, contextPrefix, contextText string) string {
	primary = truncateNotifyText(primary)
	contextText = truncateNotifyRunes(contextText, maxNotifyContextLen)
	switch {
	case primary != "" && contextText != "":
		if isRedundantContext(primary, contextText) {
			return primary
		}
		if contextPrefix != "" {
			return primary + "\n" + contextPrefix + contextText
		}
		return primary + "\n" + contextText
	case primary != "":
		return primary
	default:
		return contextText
	}
}

func truncateNotifyText(s string) string {
	return truncateNotifyRunes(s, maxNotifyBodyLen)
}

func truncateNotifyRunes(s string, maxLen int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if maxLen <= 0 || utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxLen-1]) + "…"
}
