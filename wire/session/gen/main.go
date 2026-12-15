// Command gen exports the shared session contract. From wire/session run
// go run ./gen to update the checked-in frontend file, or add -check in CI.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/AgentsHarness/capri-hub/wire/session"
)

const output = "../../../acp-fe/src/api/types/session.generated.ts"

func main() {
	out := flag.String("out", output, "output TypeScript file")
	check := flag.Bool("check", false, "fail instead of writing if the generated contract differs")
	flag.Parse()
	data, err := generate(".")
	if err == nil && *check {
		var current []byte
		current, err = os.ReadFile(*out)
		if err == nil && !bytes.Equal(current, data) {
			err = fmt.Errorf("%s is stale, run go run ./gen", *out)
		}
	} else if err == nil {
		err = os.WriteFile(*out, data, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func generate(dir string) ([]byte, error) {
	paths := map[string]string{}
	since := map[string]int{}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, decl := range f.Decls {
			group, ok := decl.(*ast.GenDecl)
			if !ok || group.Tok != token.CONST {
				continue
			}
			if err := collect(group, paths, since); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}
	}
	if len(paths) == 0 || len(since) == 0 {
		return nil, fmt.Errorf("missing contract, run from wire/session")
	}
	dependencies := map[string]string{}
	for key := range since {
		if base := session.NativeExtensionDependency(key); base != "" {
			if _, ok := since[base]; !ok {
				return nil, fmt.Errorf("%s requires unknown capability %s", key, base)
			}
			dependencies[key] = base
		}
	}
	var b bytes.Buffer
	b.WriteString(`// Generated from acp-hub/wire/session. Do not edit.
// From that directory run go run ./gen to update or go run ./gen -check to verify.

`)
	fmt.Fprintf(&b, "export const CAPABILITY_VERSION = %d\n", session.CapabilityVersion)
	fmt.Fprintf(&b, "export const WORKSPACE_VERSION = %d\n\n", session.WorkspaceVersion)
	// JSON sorts map keys and escapes all wire strings deterministically.
	write := func(name string, value any) {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(&b, "export const %s = %s as const\n\n", name, data)
	}
	write("PROTOCOL_SINCE", map[string]int{
		"unifiedResponse": session.UnifiedResponseVersion,
		"providerPaths":   session.ProviderPathsVersion,
	})
	write("SESSION_PATH", paths)
	write("EXTENSION_PATH", session.ExtensionPaths())
	write("CAPABILITY_SINCE", since)
	b.WriteString("export type Capability = keyof typeof CAPABILITY_SINCE\n")
	b.WriteString("export type ExtensionKey = Extract<Capability, `${string}.${string}`>\n\n")
	write("EXTENSION_REQUIRES", dependencies)
	b.WriteString("export type WorkspaceCapabilities = {\n  version: number\n")
	for _, field := range reflect.VisibleFields(reflect.TypeFor[session.WorkspaceCapabilities]()) {
		if field.Type.Kind() == reflect.Bool {
			key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			fmt.Fprintf(&b, "  %s?: boolean\n", key)
		}
	}
	b.WriteString("}\n")
	return b.Bytes(), nil
}

// Only *Path literals and tagged capability groups are part of this export.
// Other wire strings (rewind modes, detail levels, etc.) are not grants.
func collect(group *ast.GenDecl, paths map[string]string, since map[string]int) error {
	version := -1
	if group.Doc != nil {
		for _, comment := range group.Doc.List {
			if raw, ok := strings.CutPrefix(comment.Text, "//capri:since"); ok {
				v, err := strconv.Atoi(strings.TrimSpace(raw))
				if err != nil || v < 0 || v > session.CapabilityVersion {
					return fmt.Errorf("invalid catalog version %q", raw)
				}
				version = v
			}
		}
	}
	for _, spec := range group.Specs {
		s := spec.(*ast.ValueSpec)
		name := s.Names[0].Name
		path, isPath := strings.CutSuffix(name, "Path")
		if !isPath && version < 0 {
			continue
		}
		if len(s.Names) != 1 || len(s.Values) != 1 {
			return fmt.Errorf("%s requires a single string literal", name)
		}
		literal, ok := s.Values[0].(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING {
			return fmt.Errorf("%s requires a string literal", name)
		}
		value, err := strconv.Unquote(literal.Value)
		if err != nil || value == "" || isPath != strings.HasPrefix(value, "/") {
			return fmt.Errorf("invalid %s: %s", name, literal.Value)
		}
		if isPath {
			paths[path] = value
		} else if _, duplicate := since[value]; duplicate {
			return fmt.Errorf("duplicate capability %s", value)
		} else {
			since[value] = version
		}
	}
	return nil
}
