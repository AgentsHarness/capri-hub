package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFrontendContract(t *testing.T) {
	generated, err := generate("..")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", output)
	if _, err := os.Stat(filepath.Dir(path)); os.IsNotExist(err) {
		t.Skip("frontend checkout absent")
	}
	if err := writeOrCheck(path, generated.metadata, true); err != nil {
		t.Error(err)
	}
	if err := writeOrCheck(payloadPath(path), generated.payloads, true); err != nil {
		t.Error(err)
	}
	for name, data := range generated.modules {
		if err := writeOrCheck(modulePath(path, name), data, true); err != nil {
			t.Error(err)
		}
	}
}

func TestContractDiscovery(t *testing.T) {
	dir := t.TempDir()
	source := `package session
const ExamplePath = "/api/example"
const ExampleMode = "not-a-capability"
//capri:capability
const (
    Inspect = "sample.inspect"
    Manage = "sample.inspect.manage"
)
`
	file := filepath.Join(dir, "example.go")
	if err := os.WriteFile(file, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := generate(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"Example": "/api/example"`, `"sample.inspect"`, `"sample.inspect.manage": "sample.inspect"`} {
		if !bytes.Contains(got.metadata, []byte(part)) {
			t.Errorf("missing %s", part)
		}
	}
	if bytes.Contains(got.metadata, []byte("not-a-capability")) {
		t.Error("mistook a mode for a capability")
	}
	for _, extra := range []string{
		"//capri:capability\nconst Duplicate = \"sample.inspect\"",
		"//capri:capability\nconst MissingBase = \"sample.other.manage\"",
		"//capri:capability\nconst BadKey = \"/api/path\"",
		"const BrokenPath = \"relative\"",
		"const RepeatedPath = \"/api/example\"",
	} {
		if err := os.WriteFile(file, []byte(source+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := generate(dir); err == nil {
			t.Errorf("accepted invalid contract %s", extra)
		}
	}
}

func TestPayloadContract(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "request.go")
	const source = `package session
const ExamplePath = "/api/example"
//capri:capability
const Inspect = "sample.inspect"
type Mode = string
//capri:enum Mode
const (
    Fast = "fast"
    Safe = "safe"
)
type Target struct { ID string "json:\"id\"" }
type Page[T any] struct { Items []T "json:\"items,omitzero\"" }
type Example struct {
    Target
    Mode Mode "json:\"mode\""
    Data Page[Target] "json:\"data\""
    Cost *int64 "json:\"cost,omitempty\""
    Goal map[string]any "json:\"goal\""
    Flag *bool "json:\"flag\""
    Internal func() "json:\"-\""
    private string
}
`
	read := func(extra string) (*generated, error) {
		t.Helper()
		if err := os.WriteFile(file, []byte(source+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		return generate(dir)
	}
	initial, err := read("")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{
		`ModeValues = ["fast","safe"] as const`, "type Mode = typeof ModeValues[number]",
		"type Example = Target & {", "mode: Mode", "type Page<T> = {", "items?: T[]", "data: Page<Target>",
		"cost?: number", "goal: Record<string, unknown> | null", "flag: boolean | null",
	} {
		if !bytes.Contains(initial.payloads, []byte(part)) {
			t.Errorf("missing %q in %s", part, initial.payloads)
		}
	}
	path := payloadPath(filepath.Join(dir, "session.generated.ts"))
	if err := writeOrCheck(path, initial.payloads, false); err != nil {
		t.Fatal(err)
	}
	updated, err := read("type Extra string")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(initial.metadata, updated.metadata) || writeOrCheck(path, updated.payloads, true) == nil {
		t.Error("a payload-only change must fail the stale check")
	}
	for _, extra := range []string{
		"//capri:enum Mode\nconst Again = \"fast\"",
		"//capri:enum Missing\nconst Other = \"other\"",
		`func (*Example) MarshalJSON() ([]byte, error) { return nil, nil }`,
		"type Broken Undefined", "type Broken []byte",
		`type Broken struct { Value string }`,
		`type Broken struct { A, B int "json:\"id\"" }`,
		`type Broken struct { Target "json:\"target\"" }`,
		`type Broken struct { Value int "json:\"value,string\"" }`,
		`type Broken struct { A int "json:\"v\""; B int "json:\"v\"" }`,
	} {
		if _, err := read(extra); err == nil {
			t.Errorf("accepted malformed payload %s", extra)
		}
	}
}
