package main

import (
	"errors"
	"net/http"

	"github.com/AgentsHarness/capri-hub/internal/hub"
)

// ── outbound push notifications (ntfy) ────────────────────────────────

func writeNotifyErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hub.ErrNotifyTopicRequired),
		errors.Is(err, hub.ErrNotifyTopicInvalid),
		errors.Is(err, hub.ErrNotifyURLInvalid),
		errors.Is(err, hub.ErrNotifyURLPrivate),
		errors.Is(err, hub.ErrNotifyTokenInvalid):
		writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
	default:
		writeJSON(w, 502, map[string]any{"ok": false, "error": err.Error()})
	}
}

// handleNotificationsGet: GET /api/notifications — caller's own push config
// (admin = "root", ordinary users = their user id). Token is never returned.
func handleNotificationsGet(h *hub.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ident, _ := identityOf(r)
		writeJSON(w, 200, map[string]any{
			"ok":     true,
			"config": h.NotifyConfigFor(ident.prefsOwner()),
		})
	}
}

// handleNotificationsPut: PUT /api/notifications — update caller's push config.
func handleNotificationsPut(h *hub.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body hub.NotifyConfigUpdate
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "请求体不是合法 JSON"})
			return
		}
		ident, _ := identityOf(r)
		view, err := h.SetNotifyConfigFor(ident.prefsOwner(), body)
		if err != nil {
			writeNotifyErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "config": view})
	}
}

// handleNotificationsTest: POST /api/notifications/test — send one synchronous
// test notification using either the optional body config or the saved config.
func handleNotificationsTest(h *hub.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Config *hub.NotifyConfigUpdate `json:"config,omitempty"`
		}
		if r.Body != nil && r.ContentLength != 0 {
			if err := readJSON(r, &body); err != nil {
				writeJSON(w, 400, map[string]any{"ok": false, "error": "请求体不是合法 JSON"})
				return
			}
		}
		ident, _ := identityOf(r)
		if err := h.TestNotifyFor(r.Context(), ident.prefsOwner(), body.Config); err != nil {
			writeNotifyErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}
