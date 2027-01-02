package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AgentsHarness/capri-hub/internal/hub"
)

func TestNotificationsAPI(t *testing.T) {
	dir := t.TempDir()
	var received []map[string]any
	var lastAuth string
	ntfyStatus := 200
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		var msg map[string]any
		_ = json.NewDecoder(r.Body).Decode(&msg)
		received = append(received, msg)
		w.WriteHeader(ntfyStatus)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ntfySrv.Close()

	h, srv := newUsersTestServer(t, dir)
	h.ConfigureNotifications(hub.NotifyOptions{
		PublicURL:        "https://agents.example.com",
		DefaultServerURL: ntfySrv.URL,
		DefaultPublicURL: "https://ntfy.example.com",
		DefaultToken:     "tk_default",
	})

	_, aliceToken := createUser(t, srv, "alice")
	guestRec, err := h.CreateGuestToken("guest", 0, []hub.GuestSession{{HostID: "h1", SessionID: "s1"}})
	if err != nil {
		t.Fatal(err)
	}
	guestTok := guestRec.Token

	// Unauthenticated and guest callers are rejected.
	if status, _, _ := callJSON(t, srv, "", http.MethodGet, "/api/notifications", nil); status != 401 {
		t.Fatalf("unauth GET status = %d, want 401", status)
	}
	if status, _, _ := callJSON(t, srv, guestTok, http.MethodGet, "/api/notifications", nil); status != 403 {
		t.Fatalf("guest GET status = %d, want 403", status)
	}
	if status, _, _ := callJSON(t, srv, guestTok, http.MethodPut, "/api/notifications", map[string]any{"enabled": true, "topic": "x"}); status != 403 {
		t.Fatalf("guest PUT status = %d, want 403", status)
	}
	if status, _, _ := callJSON(t, srv, guestTok, http.MethodPost, "/api/notifications/test", nil); status != 403 {
		t.Fatalf("guest test status = %d, want 403", status)
	}

	// Admin saves config; token is never echoed back.
	status, out, raw := callJSON(t, srv, "admin-secret", http.MethodPut, "/api/notifications", map[string]any{
		"enabled":         true,
		"browserEnabled":  true,
		"topic":           "capri-admin",
		"token":           "tk_admin_secret",
		"skipWhenViewing": true,
		"events": map[string]bool{
			"approvalRequired": true,
			"turnComplete":     true,
			"error":            true,
			"taskComplete":     false,
		},
	})
	if status != 200 {
		t.Fatalf("admin PUT status=%d raw=%s", status, raw)
	}
	cfg, _ := out["config"].(map[string]any)
	if cfg["hasToken"] != true || cfg["browserEnabled"] != true || cfg["topic"] != "capri-admin" || cfg["defaultServerUrl"] != "https://ntfy.example.com" {
		t.Fatalf("unexpected admin config: %s", raw)
	}
	if _, leaked := cfg["token"]; leaked {
		t.Fatalf("token leaked in response: %s", raw)
	}

	// Alice sees her own empty config, not admin's.
	status, aliceOut, aliceRaw := callJSON(t, srv, aliceToken, http.MethodGet, "/api/notifications", nil)
	if status != 200 {
		t.Fatalf("alice GET status=%d raw=%s", status, aliceRaw)
	}
	aliceCfg, _ := aliceOut["config"].(map[string]any)
	if aliceCfg["enabled"] != false || aliceCfg["topic"] != "" || aliceCfg["hasToken"] != false {
		t.Fatalf("alice saw non-empty config: %s", aliceRaw)
	}

	// Private URL rejected with 400.
	status, _, raw = callJSON(t, srv, aliceToken, http.MethodPut, "/api/notifications", map[string]any{
		"enabled":   true,
		"serverUrl": "http://127.0.0.1:8080",
		"topic":     "capri-alice",
	})
	if status != 400 {
		t.Fatalf("private serverUrl status=%d, want 400 (%s)", status, raw)
	}

	// Test push with saved config sends to ntfy with stored token.
	status, _, raw = callJSON(t, srv, "admin-secret", http.MethodPost, "/api/notifications/test", nil)
	if status != 200 {
		t.Fatalf("admin test status=%d raw=%s", status, raw)
	}
	if len(received) != 1 || received[0]["topic"] != "capri-admin" || lastAuth != "Bearer tk_admin_secret" {
		t.Fatalf("unexpected ntfy delivery: received=%+v auth=%q", received, lastAuth)
	}
	if received[0]["click"] != "https://agents.example.com" {
		t.Fatalf("click = %v", received[0]["click"])
	}

	// Test push with unsaved override reuses default server token for alice.
	status, _, raw = callJSON(t, srv, aliceToken, http.MethodPost, "/api/notifications/test", map[string]any{
		"config": map[string]any{
			"enabled": true,
			"topic":   "capri-alice-preview",
		},
	})
	if status != 200 {
		t.Fatalf("alice preview test status=%d raw=%s", status, raw)
	}
	if len(received) != 2 || received[1]["topic"] != "capri-alice-preview" || lastAuth != "Bearer tk_default" {
		t.Fatalf("unexpected alice preview delivery: received=%+v auth=%q", received, lastAuth)
	}

	// Upstream failure surfaces 502.
	ntfyStatus = 500
	status, _, raw = callJSON(t, srv, "admin-secret", http.MethodPost, "/api/notifications/test", nil)
	if status != 502 {
		t.Fatalf("upstream 500 status=%d, want 502 (%s)", status, raw)
	}
}
