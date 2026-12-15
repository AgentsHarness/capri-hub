package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateAndCheck(t *testing.T) {
	in, out := "../events.json", filepath.Join(t.TempDir(), "events.ts")
	if err := generate(in, out, true); !os.IsNotExist(err) {
		t.Fatalf("checking missing output: %v", err)
	}
	if err := generate(in, out, false); err != nil {
		t.Fatal(err)
	}
	if err := generate(in, out, true); err != nil {
		t.Fatal(err)
	}
	// Changing just the default must invalidate a previously generated mirror.
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	alternate := filepath.Join(t.TempDir(), "events.json")
	updated := bytes.Replace(raw, []byte(`"trimmable": true`), []byte(`"trimmable": false`), 1)
	if err := os.WriteFile(alternate, updated, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := generate(alternate, out, true); err == nil {
		t.Fatal("checking stale output succeeded")
	}
	if err := generate(in, out, true); err != nil {
		t.Fatalf("check overwrote the original output: %v", err)
	}
	updated = bytes.Replace(raw, []byte(`"generic"`), []byte(`"bad-default"`), 1)
	if err := os.WriteFile(alternate, updated, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := generate(alternate, out, false); err == nil {
		t.Fatal("generator accepted invalid default")
	}
	if err := generate(in, out, true); err != nil {
		t.Fatalf("invalid input overwrote generated output: %v", err)
	}
}
