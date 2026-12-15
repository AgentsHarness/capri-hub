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
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, generated) {
		t.Fatal("session.generated.ts is stale, run go run ./gen in wire/session")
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
		if !bytes.Contains(got, []byte(part)) {
			t.Errorf("missing %s", part)
		}
	}
	if bytes.Contains(got, []byte("not-a-capability")) {
		t.Error("mistook a mode for a capability")
	}
	for _, extra := range []string{
		"//capri:capability\nconst Duplicate = \"sample.inspect\"",
		"//capri:capability\nconst MissingBase = \"sample.other.manage\"",
		"//capri:capability\nconst BadKey = \"/api/path\"",
		"const BrokenPath = \"relative\"",
	} {
		if err := os.WriteFile(file, []byte(source+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := generate(dir); err == nil {
			t.Errorf("accepted invalid contract %s", extra)
		}
	}
}
