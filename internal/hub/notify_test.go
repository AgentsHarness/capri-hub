package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AgentsHarness/capri-hub/wire"
	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

type capturedNtfy struct {
	Auth string
	Msg  ntfyMessage
}

func newFakeNtfyServer(t *testing.T, statusCode int) (*httptest.Server, *[]capturedNtfy, *sync.Mutex, chan capturedNtfy) {
	t.Helper()
	var (
		mu   sync.Mutex
		list []capturedNtfy
	)
	ch := make(chan capturedNtfy, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg ntfyMessage
		_ = json.NewDecoder(r.Body).Decode(&msg)
		item := capturedNtfy{Auth: r.Header.Get("Authorization"), Msg: msg}
		mu.Lock()
		list = append(list, item)
		mu.Unlock()
		select {
		case ch <- item:
		default:
		}
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &list, &mu, ch
}

func waitNtfy(t *testing.T, ch <-chan capturedNtfy) capturedNtfy {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ntfy push")
		return capturedNtfy{}
	}
}

func expectNoNtfy(t *testing.T, ch <-chan capturedNtfy, wait time.Duration) {
	t.Helper()
	select {
	case got := <-ch:
		t.Fatalf("unexpected ntfy push: %+v", got)
	case <-time.After(wait):
	}
}

func strPtr(s string) *string { return &s }

func TestNotifyPersistenceAndValidation(t *testing.T) {
	dir := t.TempDir()
	h := NewWithDir(dir)
	h.ConfigureNotifications(NotifyOptions{
		PublicURL:        "https://agents.example.com",
		DefaultServerURL: "http://127.0.0.1:8090",
		DefaultPublicURL: "https://ntfy.example.com",
		DefaultToken:     "tk_default",
	})

	// Validation rejections.
	if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{Enabled: true, Topic: ""}); err != ErrNotifyTopicRequired {
		t.Fatalf("empty topic err = %v, want ErrNotifyTopicRequired", err)
	}
	if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{Enabled: true, Topic: "../escape"}); err != ErrNotifyTopicInvalid {
		t.Fatalf("invalid topic err = %v, want ErrNotifyTopicInvalid", err)
	}
	for _, bad := range []string{
		"http://127.0.0.1:8090",
		"http://localhost:8090",
		"http://169.254.169.254",
		"http://10.0.0.1",
		"http://192.168.1.10",
		"http://100.64.0.1",
		"http://[::1]:8080",
		"http://service.internal",
		"ftp://ntfy.sh",
		"https://user:pass@ntfy.sh",
	} {
		if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{Enabled: true, Topic: "capri-ok", ServerURL: bad}); err == nil {
			t.Fatalf("expected custom url %q to be rejected", bad)
		}
	}

	// Browser-only config works without an ntfy topic.
	browserOnly, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled:        false,
		BrowserEnabled: boolPtr(true),
	})
	if err != nil || !browserOnly.BrowserEnabled || browserOnly.Enabled {
		t.Fatalf("browser-only save failed: view=%+v err=%v", browserOnly, err)
	}

	// Valid save with token; view masks token.
	view, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled:         true,
		BrowserEnabled:  boolPtr(true),
		Topic:           "capri_root-1",
		Token:           strPtr("tk_secret_123"),
		SkipWhenViewing: boolPtr(true),
		Events:          &NotifyEvents{ApprovalRequired: true, TurnComplete: true, Error: true, TaskComplete: false},
	})
	if err != nil {
		t.Fatalf("SetNotifyConfigFor: %v", err)
	}
	if !view.Enabled || !view.BrowserEnabled || !view.HasToken || view.DefaultServerURL != "https://ntfy.example.com" || !view.DefaultServerConfigured {
		t.Fatalf("unexpected view: %+v", view)
	}

	// Update with Token == nil and BrowserEnabled == nil preserves existing values.
	view2, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled: true,
		Topic:   "capri_root-2",
		Token:   nil,
	})
	if err != nil || !view2.HasToken || !view2.BrowserEnabled || view2.Topic != "capri_root-2" {
		t.Fatalf("preserve token/browser failed: view=%+v err=%v", view2, err)
	}

	// File permissions must be 0600 and survive reload.
	st, err := os.Stat(filepath.Join(dir, "notify.json"))
	if err != nil {
		t.Fatalf("stat notify.json: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("notify.json perm = %o, want 0600", st.Mode().Perm())
	}

	h2 := NewWithDir(dir)
	reloaded := h2.NotifyConfigFor("root")
	if !reloaded.Enabled || !reloaded.BrowserEnabled || reloaded.Topic != "capri_root-2" || !reloaded.HasToken || reloaded.Events.TaskComplete {
		t.Fatalf("reloaded config mismatch: %+v", reloaded)
	}

	// Token == "" clears persisted token.
	view3, err := h2.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled: true,
		Topic:   "capri_root-2",
		Token:   strPtr(""),
	})
	if err != nil || view3.HasToken {
		t.Fatalf("clear token failed: view=%+v err=%v", view3, err)
	}
}

func TestNotifyPerOwnerDispatchDedupAndViewingSuppression(t *testing.T) {
	ntfySrv, _, _, ch := newFakeNtfyServer(t, 200)
	h := NewWithDir("")
	h.ConfigureNotifications(NotifyOptions{
		PublicURL:        "https://agents.example.com",
		DefaultServerURL: ntfySrv.URL,
		DefaultToken:     "tk_server",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.StartNotifier(ctx)

	// Two owners: root and user u1.
	u1, _, err := h.CreateUser("alice")
	if err != nil {
		t.Fatal(err)
	}
	rootHost := testPair(t, h, "h-root", "Mac Studio")
	code, _ := h.UserPairingCode(u1.ID)
	u1Tok, _, err := h.PairAs(u1.ID, code, "h-u1", "Alice Mac")
	if err != nil {
		t.Fatal(err)
	}
	_ = rootHost
	_ = u1Tok

	if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled:         true,
		Topic:           "topic-root",
		SkipWhenViewing: boolPtr(true),
		Events:          &NotifyEvents{ApprovalRequired: true, TurnComplete: true, Error: true, TaskComplete: true},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SetNotifyConfigFor(u1.ID, NotifyConfigUpdate{
		Enabled:         true,
		Topic:           "topic-alice",
		Token:           strPtr("tk_alice"),
		SkipWhenViewing: boolPtr(true),
		Events:          &NotifyEvents{ApprovalRequired: true, TurnComplete: false, Error: true, TaskComplete: false},
	}); err != nil {
		t.Fatal(err)
	}

	// Audience keep-alive: both owners have push enabled, so with 0 browsers
	// both hosts get Watchers=1, All=false, Sessions=nil.
	h.mu.Lock()
	audRoot, _ := h.audienceLocked("h-root")
	audU1, _ := h.audienceLocked("h-u1")
	h.mu.Unlock()
	if audRoot.Watchers != 1 || audRoot.All || len(audRoot.Sessions) != 0 {
		t.Fatalf("unexpected root audience: %+v", audRoot)
	}
	if audU1.Watchers != 1 || audU1.All || len(audU1.Sessions) != 0 {
		t.Fatalf("unexpected u1 audience: %+v", audU1)
	}

	// Session title + approval request on h-root → only topic-root gets it.
	if !hubRaw(h, "h-root", Event{"seq": uint64(1), "type": "session_info", "sessionId": "s1", "title": "修登录超时"}) {
		t.Fatal("ingest session_info")
	}
	if !hubRaw(h, "h-root", Event{
		"seq": uint64(2), "type": "client_request", "sessionId": "s1", "requestId": "req-1",
		"interactionKind": "permission",
		"params":          map[string]any{"toolCall": map[string]any{"title": "执行 git status"}},
	}) {
		t.Fatal("ingest client_request")
	}
	got := waitNtfy(t, ch)
	if got.Auth != "Bearer tk_server" {
		t.Fatalf("auth = %q, want Bearer tk_server", got.Auth)
	}
	if got.Msg.Topic != "topic-root" || got.Msg.Priority != 4 || got.Msg.Title != "Mac Studio 需要审批" {
		t.Fatalf("unexpected approval msg: %+v", got.Msg)
	}
	if got.Msg.Message != "执行 git status\n会话：修登录超时" {
		t.Fatalf("approval message = %q, want detail first + session context", got.Msg.Message)
	}
	if got.Msg.Click != "https://agents.example.com/?host=h-root&session=s1" {
		t.Fatalf("click = %q", got.Msg.Click)
	}

	// Duplicate requestId is deduplicated.
	if !hubRaw(h, "h-root", Event{
		"seq": uint64(3), "type": "client_request", "sessionId": "s1", "requestId": "req-1",
		"interactionKind": "permission",
	}) {
		t.Fatal("ingest dup client_request")
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	// turn_completed + done for same turn only sends ONE notification.
	if !hubRaw(h, "h-root", Event{"seq": uint64(4), "type": "turn_completed", "sessionId": "s1", "promptId": "p1", "stopReason": "end_turn"}) {
		t.Fatal("ingest turn_completed")
	}
	if !hubRaw(h, "h-root", Event{"seq": uint64(5), "type": "done", "sessionId": "s1", "promptId": "p1", "stopReason": "end_turn"}) {
		t.Fatal("ingest done")
	}
	gotTurn := waitNtfy(t, ch)
	if gotTurn.Msg.Title != "Mac Studio 已完成" || gotTurn.Msg.Priority != 3 {
		t.Fatalf("unexpected turn msg: %+v", gotTurn.Msg)
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	// Cancelled done is ignored.
	if !hubRaw(h, "h-root", Event{"seq": uint64(6), "type": "done", "sessionId": "s2", "stopReason": "cancelled"}) {
		t.Fatal("ingest cancelled done")
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	// Alice disabled turnComplete → turn_completed on h-u1 is NOT pushed,
	// while error IS pushed with Alice's own token and topic.
	if !hubRaw(h, "h-u1", Event{"seq": uint64(1), "type": "turn_completed", "sessionId": "sa", "stopReason": "end_turn"}) {
		t.Fatal("ingest u1 turn_completed")
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	if !hubRaw(h, "h-u1", Event{"seq": uint64(2), "type": "error", "sessionId": "sa", "message": "model 500"}) {
		t.Fatal("ingest u1 error")
	}
	if !hubRaw(h, "h-u1", Event{"seq": uint64(3), "type": "done", "sessionId": "sa", "stopReason": "error"}) {
		t.Fatal("ingest u1 error done")
	}
	gotErr := waitNtfy(t, ch)
	if gotErr.Msg.Topic != "topic-alice" || gotErr.Auth != "Bearer tk_alice" || gotErr.Msg.Priority != 4 {
		t.Fatalf("unexpected u1 error msg: %+v", gotErr)
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	// Browser focus suppression: while any owner browser tab has focus,
	// ntfy is suppressed for BOTH the viewed session s1 AND other sessions s2
	// (even when SkipWhenViewing is false).
	subCh, unsub, _, ok := h.TrySubscribeScopedInfo(0, "h-root", "root", "admin", SubscriberInfo{})
	if !ok {
		t.Fatal("subscribe root")
	}
	defer unsub()
	h.SetSubscriberViewing(subCh, "s1")
	h.SetSubscriberPresence(subCh, true)

	if !hubRaw(h, "h-root", Event{"seq": uint64(7), "type": "task_completed", "sessionId": "s1", "taskId": "t1", "title": "go test"}) {
		t.Fatal("ingest focused s1 task_completed")
	}
	if !hubRaw(h, "h-root", Event{"seq": uint64(8), "type": "task_completed", "sessionId": "s2", "taskId": "t2-focused", "title": "go build", "failed": true}) {
		t.Fatal("ingest focused s2 task_completed")
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	// Even with SkipWhenViewing=false, a focused browser still suppresses ntfy.
	if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled:         true,
		Topic:           "topic-root",
		SkipWhenViewing: boolPtr(false),
	}); err != nil {
		t.Fatal(err)
	}
	if !hubRaw(h, "h-root", Event{"seq": uint64(9), "type": "task_completed", "sessionId": "s2", "taskId": "t2-focused-noskip", "title": "still focused"}) {
		t.Fatal("ingest focused task_completed with skipWhenViewing=false")
	}
	expectNoNtfy(t, ch, 120*time.Millisecond)

	// Blurred/hidden browser immediately resumes ntfy for both s1 and s2.
	h.SetSubscriberPresence(subCh, false)
	if !hubRaw(h, "h-root", Event{"seq": uint64(10), "type": "task_completed", "sessionId": "s1", "taskId": "t1-blur", "title": "blurred task"}) {
		t.Fatal("ingest blurred task_completed")
	}
	gotBlur := waitNtfy(t, ch)
	if gotBlur.Msg.Message != "blurred task\n会话：修登录超时" {
		t.Fatalf("unexpected blurred msg: %+v", gotBlur.Msg)
	}

	if !hubRaw(h, "h-root", Event{"seq": uint64(11), "type": "task_completed", "sessionId": "s2", "taskId": "t2", "title": "go build", "failed": true}) {
		t.Fatal("ingest unviewed task_completed")
	}
	gotTask := waitNtfy(t, ch)
	if gotTask.Msg.Title != "Mac Studio 后台任务失败" || gotTask.Msg.Priority != 4 {
		t.Fatalf("unexpected task msg: %+v", gotTask.Msg)
	}

	// Disabling root notifications drops audience Watchers back to 0 when no browser watches.
	unsub()
	if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{Enabled: false, Topic: "topic-root"}); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	audAfter, _ := h.audienceLocked("h-root")
	h.mu.Unlock()
	if audAfter.Watchers != 0 {
		t.Fatalf("root audience watchers after disable = %d, want 0", audAfter.Watchers)
	}

	// DeleteUser cleans up u1's notify config.
	_ = h.Unpair("h-u1")
	if err := h.DeleteUser(u1.ID); err != nil {
		t.Fatal(err)
	}
	if cfg := h.NotifyConfigFor(u1.ID); cfg.Enabled || cfg.Topic != "" {
		t.Fatalf("deleted user notify config remained: %+v", cfg)
	}
}

func TestNotifyTurnPromptFromRelayAndHostFetch(t *testing.T) {
	ntfySrv, _, _, ch := newFakeNtfyServer(t, 200)
	h := NewWithDir("")
	h.ConfigureNotifications(NotifyOptions{
		PublicURL:        "https://agents.example.com",
		DefaultServerURL: ntfySrv.URL,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.StartNotifier(ctx)

	testPair(t, h, "h-live", "MacBook Air")
	if _, err := h.SetNotifyConfigFor("root", NotifyConfigUpdate{
		Enabled: true,
		Topic:   "topic-prompt",
		Events:  &NotifyEvents{ApprovalRequired: true, TurnComplete: true, Error: true, TaskComplete: true},
	}); err != nil {
		t.Fatal(err)
	}

	fh := dialFakeHostFull(t, h, "h-live", 1, 0, 0)

	// Fake host responder for /api/prompt, /api/sessions, /api/session-updates.
	go func() {
		var downAck uint64
		for {
			select {
			case raw := <-fh.ft.outbox:
				f, err := wire.Decode(raw)
				if err != nil {
					return
				}
				if f.Type != wire.TypeRequest {
					continue
				}
				if f.Seq > downAck {
					downAck = f.Seq
				}
				var body []byte
				switch f.Path {
				case capri.PromptPath:
					body = []byte(`{"ok":true}`)
				case capri.ListPath:
					body = []byte(`{"ok":true,"sessions":[{"sessionId":"s-local","title":"登录排查","cwd":"/Users/benin/ccwork/acp-fe"}]}`)
				case capri.UpdatesPath:
					body = []byte(`{"ok":true,"sessionId":"s-local","promptPreviews":["第一轮提问","把通知改成显示用户本轮的Prompt"]}`)
				default:
					body = []byte(`{"ok":true}`)
				}
				fh.send(wire.Frame{
					V: wire.ProtocolVersion, Type: wire.TypeRespond,
					ReqID: f.ReqID, Ack: downAck, ChunkSeq: 1,
					Status: json.RawMessage(`200`), Body: json.RawMessage(body),
				})
			case <-fh.done:
				return
			}
		}
	}()

	// Case 1: prompt relayed through Hub (POST /api/prompt) matches turn_completed by promptId.
	// Line 1 is this turn's prompt, line 2 is session context.
	fh.events(1, 0, `{"seq":1,"type":"session_info","sessionId":"s-hub","title":"优化测试","cwd":"/Users/benin/ccwork/acp-hub"}`)
	promptBody := json.RawMessage(`{"sessionId":"s-hub","blocks":[{"type":"text","text":"给通知加上本轮用户 Prompt"}],"meta":{"promptId":"pm-1"}}`)
	if resp, err := h.Dispatch(ctx, "h-live", http.MethodPost, capri.PromptPath, promptBody); err != nil || resp.Status != 200 {
		t.Fatalf("dispatch prompt: resp=%+v err=%v", resp, err)
	}
	fh.events(2, 0, `{"seq":2,"type":"turn_completed","sessionId":"s-hub","promptId":"pm-1","stopReason":"end_turn"}`)
	got1 := waitNtfy(t, ch)
	if got1.Msg.Title != "MacBook Air · acp-hub 已完成" {
		t.Fatalf("got1.Title = %q", got1.Msg.Title)
	}
	if got1.Msg.Message != "给通知加上本轮用户 Prompt\n会话：优化测试" {
		t.Fatalf("got1.Message = %q", got1.Msg.Message)
	}

	// Case 2: prompt NOT sent via Hub (e.g. local direct shortcut) falls back to
	// Host /api/sessions + /api/session-updates(detail=meta) promptPreviews.
	fh.events(3, 0, `{"seq":3,"type":"turn_completed","sessionId":"s-local","promptId":"pm-local","stopReason":"end_turn"}`)
	got2 := waitNtfy(t, ch)
	if got2.Msg.Title != "MacBook Air · acp-fe 已完成" {
		t.Fatalf("got2.Title = %q", got2.Msg.Title)
	}
	if got2.Msg.Message != "把通知改成显示用户本轮的Prompt\n会话：登录排查" {
		t.Fatalf("got2.Message = %q", got2.Msg.Message)
	}

	// Case 3: Host sends promptText directly on turn_completed (authoritative, no relay or fetch needed).
	// On Turn 1 when sessionTitle equals promptText, no duplicate second line is shown.
	fh.events(4, 0, `{"seq":4,"type":"session_info","sessionId":"s-direct","title":"排查构建失败","cwd":"/Users/benin/ccwork/acp-host"}`)
	fh.events(5, 0, `{"seq":5,"type":"turn_completed","sessionId":"s-direct","promptId":"pm-d1","promptText":"排查构建失败","stopReason":"end_turn"}`)
	got3 := waitNtfy(t, ch)
	if got3.Msg.Message != "排查构建失败" {
		t.Fatalf("turn 1 redundant title should collapse: got %q", got3.Msg.Message)
	}

	// Turn 2 on s-direct arrives with its own promptText (and also via user_chunk):
	// must show Turn 2's prompt on line 1, NOT Turn 1's prompt!
	fh.events(6, 0, `{"seq":6,"type":"turn_completed","sessionId":"s-direct","promptId":"pm-d2","promptText":"把第二轮改完并补单测","stopReason":"end_turn"}`)
	got4 := waitNtfy(t, ch)
	if got4.Msg.Message != "把第二轮改完并补单测\n会话：排查构建失败" {
		t.Fatalf("turn 2 promptText message = %q", got4.Msg.Message)
	}

	// Case 4: user_chunk on live stream captures prompt for a non-relayed turn even without promptText.
	fh.events(7, 0, `{"seq":7,"type":"session_info","sessionId":"s-chunk","title":"首个问题","cwd":"/Users/benin/ccwork/acp-fe"}`)
	fh.events(8, 0, `{"seq":8,"type":"user_chunk","sessionId":"s-chunk","promptId":"pm-c2","text":"第二轮从直连发出的问题"}`)
	fh.events(9, 0, `{"seq":9,"type":"turn_completed","sessionId":"s-chunk","promptId":"pm-c2","stopReason":"end_turn"}`)
	got5 := waitNtfy(t, ch)
	if got5.Msg.Message != "第二轮从直连发出的问题\n会话：首个问题" {
		t.Fatalf("user_chunk message = %q", got5.Msg.Message)
	}
}

func TestNotifyNeverLeaksPreviousTurnPromptOnMiss(t *testing.T) {
	st := newNotifyWorkerState()
	st.setSessionMeta("h1", "s1", "第一轮问题", "/work/capri")
	st.setPrompt("h1", "s1", "p1", "第一轮问题", true)

	cfg := NotifyConfig{
		Enabled: true,
		Topic:   "t1",
		Events:  defaultNotifyEvents(),
	}
	raw := json.RawMessage(`{"type":"turn_completed","sessionId":"s1","promptId":"p2","stopReason":"end_turn"}`)
	msg, ok := buildNotifyMessage(st, cfg, NotifyOptions{}, notifyWorkItem{
		ownerID: "root", hostID: "h1", hostName: "Mac", eventType: "turn_completed", sessionID: "s1", raw: raw,
	}, "", time.Now())
	if !ok {
		t.Fatal("expected notification")
	}
	if strings.HasPrefix(msg.Message, "第一轮问题") {
		t.Fatalf("leaked Turn 1 prompt as Turn 2 primary detail: %q", msg.Message)
	}
	if msg.Message != "回合已完成\n会话：第一轮问题" {
		t.Fatalf("unexpected fallback message: %q", msg.Message)
	}
}
