// Package events is the shared table of Capri wire event types.
//
// events.json is the source of truth for the traits the host and hub
// need to tell transcript from control: what may be dropped under
// outbox pressure, what may be replaced with a trimmed placeholder when nobody
// watches a session, what is terminal, what carries a session id, and how the
// frontend treats the event. Add a new wire type there, not to a per-repo
// string list.
//
// The frontend mirror is generated from the same file by gen/. This package is
// compiled into both binaries; it performs no I/O at runtime.
package events

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
)

// RenderMode says how the frontend treats a wire type.
type RenderMode string

const (
	// RenderTyped events have a dedicated frontend handler.
	RenderTyped RenderMode = "typed"
	// RenderGeneric events go through the generic notification path, or are a
	// forward-compat carrier for kinds the host has not modeled.
	RenderGeneric RenderMode = "generic"
	// RenderIgnored events are known and intentionally not rendered.
	RenderIgnored RenderMode = "ignored"
)

// Traits is the classification of one wire event type.
type Traits struct {
	// Droppable events may be replaced by a trimmed placeholder under outbox
	// pressure; a slow subscriber's queue may also drop them.
	Droppable bool `json:"droppable"`
	// Trimmable events may be replaced by a trimmed placeholder when no
	// browser session is watching the session they belong to.
	Trimmable bool `json:"trimmable"`
	// Terminal events carry turn evidence or a terminal state.
	Terminal bool `json:"terminal"`
	// SessionScoped events carry a sessionId used for audience/guest filtering.
	SessionScoped bool `json:"sessionScoped"`
	// TurnTerminal closes the current turn. A tool, task or agent finishing
	// can supply terminal evidence without closing its parent's turn.
	TurnTerminal bool `json:"turnTerminal"`
	// HubCritical reserves space on a browser subscriber's queue. The hub
	// can refill most events from its ring, unlike the host's uplink log.
	HubCritical bool `json:"hubCritical"`
	// ForwardUpdate relays a SessionUpdate verbatim as {type, update}.
	// Event names alone never authorize lifting a generic update to the wire.
	ForwardUpdate bool `json:"forwardUpdate"`
	// Render is the frontend treatment.
	Render RenderMode `json:"render"`
}

// Table is a validated event catalog, also used by the TypeScript generator.
type Table struct {
	Version int               `json:"version"`
	Default Traits            `json:"default"`
	Kinds   map[string]Traits `json:"kinds"`
}

//go:embed events.json
var source []byte

var loaded = mustLoad(source)

func mustLoad(raw []byte) Table {
	t, err := Parse(raw)
	if err != nil {
		panic(fmt.Sprintf("events: malformed events.json: %v", err))
	}
	return t
}

var kindName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Parse validates embedded and externally supplied catalogs identically.
func Parse(raw []byte) (Table, error) {
	var t Table
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return Table{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Table{}, fmt.Errorf("trailing input")
	}
	if t.Version != 1 {
		return Table{}, fmt.Errorf("unsupported version %d", t.Version)
	}
	if len(t.Kinds) == 0 {
		return Table{}, fmt.Errorf("no kinds")
	}
	if err := checkFields(json.NewDecoder(bytes.NewReader(raw)), ""); err != nil {
		return Table{}, err
	}
	if err := t.Default.validate(); err != nil {
		return Table{}, fmt.Errorf("default: %w", err)
	}
	if t.Default.ForwardUpdate || t.Default.HubCritical || t.Default.Terminal || t.Default.Droppable {
		return Table{}, fmt.Errorf("default must not opt unknown events into forwarding, priority, terminal or drop handling")
	}
	for name, tr := range t.Kinds {
		if !kindName.MatchString(name) {
			return Table{}, fmt.Errorf("invalid event type %q", name)
		}
		if err := tr.validate(); err != nil {
			return Table{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	return t, nil
}

func (tr Traits) validate() error {
	switch tr.Render {
	case RenderTyped, RenderGeneric, RenderIgnored:
	default:
		return fmt.Errorf("invalid render %q", tr.Render)
	}
	if tr.TurnTerminal && (!tr.Terminal || !tr.HubCritical) {
		return fmt.Errorf("turnTerminal requires terminal and hubCritical")
	}
	if (tr.Droppable && tr.Terminal) || (tr.HubCritical && (tr.Droppable || tr.Trimmable)) {
		return fmt.Errorf("inconsistent drop policy for critical or terminal event")
	}
	if tr.ForwardUpdate && (!tr.SessionScoped || tr.Render != RenderTyped || tr.HubCritical) {
		return fmt.Errorf("forwardUpdate requires an ordinary typed session event")
	}
	return nil
}

// encoding/json accepts duplicate names and null or missing booleans. Check
// the object keys before relying on those zero values for delivery decisions.
func checkFields(dec *json.Decoder, path string) error {
	value, err := dec.Token()
	if err != nil {
		return err
	}
	if value == nil {
		return fmt.Errorf("%s: unexpected null", path)
	}
	if value != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key := tok.(string)
		if seen[key] {
			return fmt.Errorf("%s: duplicate key %q", path, key)
		}
		seen[key] = true
		if err := checkFields(dec, path+"/"+key); err != nil {
			return err
		}
	}
	if path != "/kinds" {
		// DisallowUnknownFields still accepts case-insensitive aliases. Only
		// the canonical spelling may set a policy flag.
		required := []string{"version", "default", "kinds"}
		if path != "" {
			required = []string{"droppable", "trimmable", "terminal", "sessionScoped", "render"}
			delete(seen, "turnTerminal")
			delete(seen, "hubCritical")
			delete(seen, "forwardUpdate")
		}
		for _, key := range required {
			if !seen[key] {
				return fmt.Errorf("%s: missing %q", path, key)
			}
			delete(seen, key)
		}
		for key := range seen {
			return fmt.Errorf("%s: unexpected key %q", path, key)
		}
	}
	_, err = dec.Token()
	return err
}

// Trait returns the traits for typ, or the table's default for an unlisted
// wire type.
func Trait(typ string) Traits {
	if tr, ok := loaded.Kinds[typ]; ok {
		return tr
	}
	return loaded.Default
}

// Known reports whether typ is explicitly listed in the table.
func Known(typ string) bool {
	_, ok := loaded.Kinds[typ]
	return ok
}

// Droppable reports whether events of typ may be replaced under outbox
// pressure.
func Droppable(typ string) bool { return Trait(typ).Droppable }

// Trimmable reports whether events of typ may be replaced when nobody watches
// their session.
func Trimmable(typ string) bool { return Trait(typ).Trimmable }

// Terminal reports whether events of typ carry turn evidence or a terminal
// state.
func Terminal(typ string) bool { return Trait(typ).Terminal }

// SessionScoped reports whether events of typ carry a session id.
func SessionScoped(typ string) bool { return Trait(typ).SessionScoped }

// Render returns the frontend treatment for typ.
func Render(typ string) RenderMode { return Trait(typ).Render }
