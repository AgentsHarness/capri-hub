// Command gen exports the shared session contract. From wire/session run
// go run ./gen to update both frontend files, or add -check in CI.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/AgentsHarness/capri-hub/wire/session"
)

const output = "../../../acp-fe/src/api/types/session.generated.ts"

const header = `// Generated from acp-hub/wire/session. Do not edit.
// From that directory run go run ./gen to update or go run ./gen -check to verify.

`

type generated struct {
	metadata []byte
	payloads []byte
	modules  map[string][]byte
}

func payloadPath(path string) string {
	return modulePath(path, "payloads")
}

func modulePath(path, name string) string {
	base := strings.TrimSuffix(strings.TrimSuffix(path, ".ts"), ".generated")
	return base + "." + name + ".generated.ts"
}

func main() {
	out := flag.String("out", output, "output TypeScript file")
	check := flag.Bool("check", false, "fail instead of writing if the generated contract differs")
	flag.Parse()
	files, err := generate(".")
	if err == nil {
		err = writeOrCheck(*out, files.metadata, *check)
	}
	if err == nil {
		err = writeOrCheck(payloadPath(*out), files.payloads, *check)
	}
	if err == nil {
		for name, data := range files.modules {
			if err = writeOrCheck(modulePath(*out, name), data, *check); err != nil {
				break
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func writeOrCheck(path string, data []byte, check bool) error {
	if !check {
		return os.WriteFile(path, data, 0o644)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, data) {
		return fmt.Errorf("%s is stale, run go run ./gen", path)
	}
	return nil
}

func generate(dir string) (*generated, error) {
	newSchema := func() payloadSchema {
		return payloadSchema{types: map[string]*ast.TypeSpec{}, enums: map[string][]string{}}
	}
	payloads := newSchema()
	modules := map[string]payloadSchema{}
	paths := map[string]string{}
	capabilities := map[string]struct{}{}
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
		// An independent service can opt into a separate payload module.
		// Its routes still share the same duplicate and grant checks.
		schema := payloads
		if f.Doc != nil {
			for _, comment := range f.Doc.List {
				if name, ok := strings.CutPrefix(comment.Text, "//capri:module "); ok {
					if !token.IsIdentifier(name) || name == "payloads" || modules[name].types != nil {
						return nil, fmt.Errorf("%s: invalid or duplicate module %q", file, name)
					}
					schema = newSchema()
					modules[name] = schema
				}
			}
		}
		for _, decl := range f.Decls {
			// Generated fields must describe the JSON actually sent on the wire.
			if method, ok := decl.(*ast.FuncDecl); ok && method.Recv != nil && method.Name.Name == "MarshalJSON" {
				return nil, fmt.Errorf("%s: custom MarshalJSON bypasses the session schema, use an explicit payload", file)
			}
			group, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			if group.Tok == token.TYPE {
				for _, spec := range group.Specs {
					typ := spec.(*ast.TypeSpec)
					if typ.Name.IsExported() {
						schema.types[typ.Name.Name] = typ
					}
				}
				continue
			}
			if group.Tok != token.CONST {
				continue
			}
			if err := collect(group, paths, capabilities, schema.enums); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}
	}
	if len(paths) == 0 || len(capabilities) == 0 {
		return nil, fmt.Errorf("missing contract, run from wire/session")
	}
	dependencies := map[string]string{}
	for key := range capabilities {
		if base := session.NativeExtensionDependency(key); base != "" {
			if _, ok := capabilities[base]; !ok {
				return nil, fmt.Errorf("%s requires unknown capability %s", key, base)
			}
			dependencies[key] = base
		}
	}
	var b bytes.Buffer
	b.WriteString(header)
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
	write("SESSION_PATH", paths)
	write("CAPABILITIES", slices.Sorted(maps.Keys(capabilities)))
	b.WriteString("export type Capability = typeof CAPABILITIES[number]\n")
	b.WriteString("export type ExtensionKey = Extract<Capability, `${string}.${string}`>\n\n")
	write("EXTENSION_REQUIRES", dependencies)
	types, err := payloads.render()
	if err != nil {
		return nil, err
	}
	filesOut := &generated{metadata: bytes.TrimSuffix(b.Bytes(), []byte("\n")), payloads: types, modules: map[string][]byte{}}
	for name, schema := range modules {
		data, err := schema.render()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		filesOut.modules[name] = data
	}
	return filesOut, nil
}

// Capability keys and enums have separate namespaces. Only paths and
// explicitly marked constant groups are part of the browser contract.
func collect(group *ast.GenDecl, paths map[string]string, capabilities map[string]struct{}, enums map[string][]string) error {
	var capability bool
	var enum string
	if group.Doc != nil {
		for _, comment := range group.Doc.List {
			if comment.Text == "//capri:capability" {
				capability = true
			}
			if name, ok := strings.CutPrefix(comment.Text, "//capri:enum "); ok {
				enum = strings.TrimSpace(name)
				if !token.IsIdentifier(enum) || !ast.IsExported(enum) {
					return fmt.Errorf("invalid enum name %q", enum)
				}
			}
		}
	}
	for _, spec := range group.Specs {
		s := spec.(*ast.ValueSpec)
		name := s.Names[0].Name
		path, isPath := strings.CutSuffix(name, "Path")
		if !isPath && !capability && enum == "" {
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
		if enum != "" {
			if capability || isPath || slices.Contains(enums[enum], value) {
				return fmt.Errorf("invalid or duplicate %s value %q", enum, value)
			}
			enums[enum] = append(enums[enum], value)
		} else if isPath {
			if path == "" || paths[path] != "" || isDuplicatePath(paths, value) {
				return fmt.Errorf("invalid or duplicate path %q for %s", value, name)
			}
			paths[path] = value
		} else if _, duplicate := capabilities[value]; duplicate {
			return fmt.Errorf("duplicate capability %s", value)
		} else {
			capabilities[value] = struct{}{}
		}
	}
	return nil
}

func isDuplicatePath(paths map[string]string, value string) bool {
	for _, path := range paths {
		if path == value {
			return true
		}
	}
	return false
}
