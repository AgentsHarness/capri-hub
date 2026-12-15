package events

import (
	"strings"
	"testing"
)

func TestDefaultTraits(t *testing.T) {
	want := Traits{
		Droppable:     false,
		Trimmable:     true,
		Terminal:      false,
		SessionScoped: false,
		Render:        RenderGeneric,
	}
	if loaded.Default != want {
		t.Fatalf("default = %+v, want %+v", loaded.Default, want)
	}
	if got := Trait("a_type_that_does_not_exist"); got != want {
		t.Fatalf("unknown type traits = %+v, want the default", got)
	}
	if Known("a_type_that_does_not_exist") {
		t.Fatal("unknown type reported as known")
	}
	if !Trimmable("a_type_that_does_not_exist") {
		t.Fatal("unknown types must default to trimmable")
	}
}

func TestParseRejectsMalformedCatalog(t *testing.T) {
	const base = `{"version":1,"default":{"droppable":false,"trimmable":true,"terminal":false,"sessionScoped":false,"render":"generic"},"kinds":{"test_event":{"droppable":false,"trimmable":false,"terminal":false,"sessionScoped":true,"render":"typed"}}}`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, from, to string }{
		{"version", `"version":1`, `"version":2`},
		{"empty table", base, `{"version":1,"kinds":{}}`},
		{"missing default", base, `{"version":1,"kinds":{"a":{"droppable":false,"trimmable":false,"terminal":false,"sessionScoped":true,"render":"typed"}}}`},
		{"invalid default", `"generic"`, `"other"`},
		{"unsafe default", `"generic"`, `"generic","hubCritical":true`},
		{"invalid kind", `"test_event"`, `"not a kind"`},
		{"duplicate kind", `"test_event":`, `"test_event":{},"test_event":`},
		{"invalid render", `"typed"`, `"other"`},
		{"unknown key", `"terminal":false`, `"terminla":false`},
		{"noncanonical flag", `"typed"`, `"typed","ForwardUpdate":true`},
		{"shadowed flag", `"terminal":false`, `"terminal":false,"Terminal":true`},
		{"missing flag", `"sessionScoped":true,`, ""},
		{"null", `"sessionScoped":true`, `"sessionScoped":null`},
		{"duplicate field", `"terminal":false`, `"terminal":true,"terminal":false`},
		{"turn without protection", `"typed"`, `"typed","turnTerminal":true`},
		{"trimmable critical", `"trimmable":false`, `"trimmable":true,"hubCritical":true`},
		{"droppable terminal", `"droppable":false,"trimmable":false,"terminal":false`, `"droppable":true,"trimmable":false,"terminal":true`},
		{"forward control", `"typed"`, `"typed","forwardUpdate":true,"hubCritical":true`},
		{"trailing", `}}}`, `}}}{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := strings.Replace(base, test.from, test.to, 1)
			if _, err := Parse([]byte(raw)); err == nil {
				t.Errorf("accepted invalid catalog %s", raw)
			}
		})
	}
}

// TestRequiredWireTypes pins the types the host and frontend already classify;
// a rename in events.json must not silently fall back to the default.
func TestRequiredWireTypes(t *testing.T) {
	want := map[string]struct {
		droppable bool
		trimmable bool
		render    RenderMode
	}{
		"chunk":                   {true, true, RenderTyped},
		"thought":                 {true, true, RenderTyped},
		"user_chunk":              {true, true, RenderTyped},
		"user_message":            {false, true, RenderTyped},
		"text":                    {false, true, RenderTyped},
		"image":                   {false, true, RenderTyped},
		"tool_call":               {false, true, RenderTyped},
		"tool_call_update":        {false, true, RenderTyped},
		"plan":                    {false, true, RenderTyped},
		"session_notification":    {false, true, RenderGeneric},
		"ext_notification":        {false, true, RenderGeneric},
		"turn_completed":          {false, false, RenderTyped},
		"usage":                   {false, false, RenderTyped},
		"gen_rate":                {true, false, RenderTyped},
		"log":                     {true, false, RenderIgnored},
		"session_updates_chunk":   {true, false, RenderIgnored},
		"fs_notify":               {false, false, RenderIgnored},
		"fs_index":                {false, false, RenderIgnored},
		"fs_index_delta":          {false, false, RenderIgnored},
		"search_content_status":   {true, false, RenderIgnored},
		"search_fuzzy_status":     {true, false, RenderTyped},
		"pty_notification":        {false, false, RenderIgnored},
		"leader_reconnected":      {false, false, RenderIgnored},
		"leader_version_mismatch": {false, false, RenderIgnored},
		"git_worktree_status":     {false, false, RenderIgnored},
		"config_changed":          {false, false, RenderIgnored},
		"settings_update":         {false, false, RenderIgnored},
		"trimmed":                 {false, false, RenderIgnored},
	}
	for typ, w := range want {
		tr, ok := loaded.Kinds[typ]
		if !ok {
			t.Errorf("%s missing from events.json", typ)
			continue
		}
		if tr.Droppable != w.droppable || tr.Trimmable != w.trimmable || tr.Render != w.render {
			t.Errorf("%s = %+v, want droppable=%v trimmable=%v render=%v",
				typ, tr, w.droppable, w.trimmable, w.render)
		}
	}
}

func TestTerminalTypes(t *testing.T) {
	for _, typ := range []string{"turn_completed", "tool_call_update", "done", "cancelled", "error"} {
		if !Terminal(typ) {
			t.Errorf("%s must be terminal", typ)
		}
	}
	for _, typ := range []string{"chunk", "plan", "trimmed"} {
		if Terminal(typ) {
			t.Errorf("%s must not be terminal", typ)
		}
	}
}
