// Command gen exports the event contract. From wire/events, run go run ./gen
// to update the TypeScript mirror, or go run ./gen -check to verify it.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/AgentsHarness/capri-hub/wire/events"
)

func main() {
	in := flag.String("in", "events.json", "path to events.json")
	out := flag.String("out", "../../../acp-fe/src/api/types/events.generated.ts", "output TypeScript file")
	check := flag.Bool("check", false, "fail without writing if the generated contract differs")
	flag.Parse()
	if err := generate(*in, *out, *check); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func generate(in, out string, check bool) error {
	raw, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	table, err := events.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", in, err)
	}
	data := render(table)
	if !check {
		return os.WriteFile(out, data, 0o644)
	}
	current, err := os.ReadFile(out)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, data) {
		return fmt.Errorf("%s is stale, run go run ./gen", out)
	}
	return nil
}

func render(table events.Table) []byte {
	var b bytes.Buffer
	b.WriteString(`// Generated from acp-hub/wire/events/events.json. Do not edit.
// From wire/events run go run ./gen to update or go run ./gen -check to verify.

`)
	fmt.Fprintf(&b, "export const HOST_EVENT_VERSION = %d\n\n", table.Version)
	fmt.Fprintf(&b, "export type HostEventRender = %q | %q | %q\n", events.RenderTyped, events.RenderGeneric, events.RenderIgnored)
	// Marshal the same struct for the default and every type. Optional catalog
	// flags become explicit false values on the TypeScript side, just as in Go.
	traits := func(tr events.Traits) []byte {
		data, err := json.Marshal(tr)
		if err != nil {
			panic(err)
		}
		return data
	}
	fmt.Fprintf(&b, "\nexport const DEFAULT_HOST_EVENT_TRAIT = %s as const\n", traits(table.Default))
	b.WriteString(`
export type HostEventTrait = {
  readonly [K in keyof typeof DEFAULT_HOST_EVENT_TRAIT]: K extends 'render' ? HostEventRender : boolean
}

export const HOST_EVENT_TRAITS = {
`)
	for _, name := range slices.Sorted(maps.Keys(table.Kinds)) {
		fmt.Fprintf(&b, "  %q: %s,\n", name, traits(table.Kinds[name]))
	}
	b.WriteString(`} as const satisfies Readonly<Record<string, HostEventTrait>>

export type HostEventType = keyof typeof HOST_EVENT_TRAITS

export function isHostEventType(type: string): type is HostEventType {
  return Object.hasOwn(HOST_EVENT_TRAITS, type)
}

export function hostEventTrait(type: string): HostEventTrait {
  return isHostEventType(type) ? HOST_EVENT_TRAITS[type] : DEFAULT_HOST_EVENT_TRAIT
}

const types = Object.keys(HOST_EVENT_TRAITS) as HostEventType[]
export const SILENT_HOST_TYPES: ReadonlySet<string> = new Set(
  types.filter(type => HOST_EVENT_TRAITS[type].render === 'ignored'),
)
export const TURN_TERMINAL_TYPES: ReadonlySet<string> = new Set(
  types.filter(type => HOST_EVENT_TRAITS[type].turnTerminal),
)

type ForwardedUpdateType = {
  [T in HostEventType]: (typeof HOST_EVENT_TRAITS)[T]['forwardUpdate'] extends true ? T : never
}[HostEventType]

export const FORWARDED_UPDATE_TYPES: readonly ForwardedUpdateType[] = types.filter(
  (type): type is ForwardedUpdateType => HOST_EVENT_TRAITS[type].forwardUpdate,
)

export type ForwardedSessionUpdate = {
  [T in ForwardedUpdateType]: {
    type: T
    sessionId?: string
    update: { sessionUpdate: T } & Record<string, unknown>
    meta?: Record<string, unknown>
  }
}[ForwardedUpdateType]
`)
	return b.Bytes()
}
