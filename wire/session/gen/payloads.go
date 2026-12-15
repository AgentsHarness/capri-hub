package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Read the Go syntax alongside the path declarations. Reflection loses the
// names of string aliases and the type parameter of ActivitySource[T].
type payloadSchema struct {
	types map[string]*ast.TypeSpec
	enums map[string][]string
}

// The status snapshot contains a custom SessionState.MarshalJSON, the event
// stream has its own schema and the workspace flags are in the metadata file.
func separateContract(name string) bool {
	switch name {
	case "Status", "SessionState", "ClientCaps", "FSCaps", "Event", "WorkspaceCapabilities":
		return true
	}
	return false
}

func (s payloadSchema) render() ([]byte, error) {
	var out bytes.Buffer
	out.WriteString(header)
	for _, name := range slices.Sorted(maps.Keys(s.enums)) {
		spec := s.types[name]
		if spec == nil || !isIdent(spec.Type, "string") {
			return nil, fmt.Errorf("%s must name a string type", name)
		}
		values, err := json.Marshal(s.enums[name])
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&out, "export const %sValues = %s as const\nexport type %s = typeof %sValues[number]\n\n", name, values, name, name)
	}
	for _, name := range slices.Sorted(maps.Keys(s.types)) {
		if s.enums[name] != nil {
			continue
		}
		spec := s.types[name]
		params := ""
		if spec.TypeParams != nil {
			params = "<" + spec.TypeParams.List[0].Names[0].Name + ">"
			if spec.TypeParams.NumFields() != 1 || !isIdent(spec.TypeParams.List[0].Type, "any") {
				return nil, fmt.Errorf("unsupported type parameters on %s", name)
			}
		}
		var body string
		var err error
		if fields, ok := spec.Type.(*ast.StructType); ok {
			body, err = s.object(fields, params)
		} else {
			body, err = s.fieldType(spec.Type, params)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		fmt.Fprintf(&out, "export type %s%s = %s\n\n", name, params, body)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func isIdent(expr ast.Expr, name string) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == name
}

func (s payloadSchema) object(st *ast.StructType, params string) (string, error) {
	var bases []string
	var fields strings.Builder
	seen := map[string]bool{}
	for _, field := range st.Fields.List {
		if len(field.Names) == 0 && field.Tag == nil {
			base, err := s.fieldType(field.Type, params)
			if err != nil {
				return "", err
			}
			bases = append(bases, base)
			continue
		}
		if len(field.Names) == 1 && !field.Names[0].IsExported() {
			continue
		}
		if len(field.Names) != 1 {
			return "", fmt.Errorf("expected one named field per JSON tag")
		}
		key, optional, err := jsonField(field)
		if err != nil {
			return "", err
		}
		if key == "-" {
			continue
		}
		if seen[key] {
			return "", fmt.Errorf("duplicate JSON field %s", key)
		}
		seen[key] = true
		expr := field.Type
		ptr, nullable := expr.(*ast.StarExpr)
		if nullable {
			expr = ptr.X
		}
		value, err := s.fieldType(expr, params)
		if err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
		if !token.IsIdentifier(key) {
			key = strconv.Quote(key)
		}
		if optional {
			key += "?"
		} else if _, isMap := expr.(*ast.MapType); nullable || isMap {
			value += " | null"
		}
		fmt.Fprintf(&fields, "  %s: %s\n", key, value)
	}
	if fields.Len() > 0 {
		bases = append(bases, "{\n"+fields.String()+"}")
	}
	if len(bases) == 0 {
		return "", fmt.Errorf("no public JSON fields")
	}
	return strings.Join(bases, " & "), nil
}

func jsonField(field *ast.Field) (string, bool, error) {
	var tag string
	if field.Tag != nil {
		tag, _ = strconv.Unquote(field.Tag.Value)
	}
	parts := strings.Split(reflect.StructTag(tag).Get("json"), ",")
	if parts[0] == "" {
		return "", false, fmt.Errorf("%s requires an explicit JSON name", field.Names[0])
	}
	for _, opt := range parts[1:] {
		if opt != "omitempty" && opt != "omitzero" {
			return "", false, fmt.Errorf("unsupported JSON option %q", opt)
		}
	}
	return parts[0], len(parts) > 1, nil
}

func (s payloadSchema) fieldType(expr ast.Expr, params string) (string, error) {
	switch t := expr.(type) {
	case *ast.Ident:
		switch t.Name {
		case "bool":
			return "boolean", nil
		case "string":
			return "string", nil
		case "any":
			return "unknown", nil
		case "int", "int32", "int64", "uint", "uint32", "uint64", "float32", "float64":
			return "number", nil
		}
		if s.types[t.Name] != nil || params == "<"+t.Name+">" {
			return t.Name, nil
		}
		return "", fmt.Errorf("unknown type %s", t.Name)
	case *ast.ArrayType:
		if t.Len != nil || isIdent(t.Elt, "byte") {
			return "", fmt.Errorf("expected a non-binary slice")
		}
		elem, err := s.fieldType(t.Elt, params)
		return elem + "[]", err
	case *ast.MapType:
		if !isIdent(t.Key, "string") {
			return "", fmt.Errorf("map requires string keys")
		}
		value, err := s.fieldType(t.Value, params)
		return "Record<string, " + value + ">", err
	case *ast.IndexExpr:
		base, err := s.fieldType(t.X, params)
		if err != nil {
			return "", err
		}
		arg, err := s.fieldType(t.Index, params)
		return base + "<" + arg + ">", err
	default:
		return "", fmt.Errorf("unsupported wire type %T", expr)
	}
}
