package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// internal/api does not export the shape of its answers, and its handlers need a database. So this reads its source: if a field,
// a route or what a route asks for changes there, this command has to follow.
func TestShapes_MatchTheAPI(t *testing.T) {
	source := apiSource(t)

	require.Equal(t, jsonFields(t, source, "grantView"), ourFields(reflect.TypeFor[grant]()))
	require.Equal(t, map[string]string{"items": "[]T", "next_cursor,omitempty": "*string"}, jsonFields(t, source, "page"))
	require.Equal(t, "string", jsonFields(t, source, "errorResponse")["error"])

	var timeFormat string
	routes := map[string]bool{} // whether each asks for a second factor
	for _, file := range source {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				if n.Names[0].Name == "timeFormat" {
					timeFormat = text(n.Values[0])
				}
			case *ast.CallExpr:
				if types.ExprString(n.Fun) == "mux.HandleFunc" {
					routes[text(n.Args[0])] = strings.Contains(types.ExprString(n.Args[1]), "Factor(")
				}
			}
			return true
		})
	}
	_, err := time.Parse(time.RFC3339, time.Now().Format(timeFormat))
	require.NoError(t, err, "encoding/json reads only this format")
	for route, factor := range map[string]bool{"GET /api/grants": false, "POST /api/grants/{id}/revoke": false} {
		asks, exists := routes[route]
		require.True(t, exists, route)
		require.Equal(t, factor, asks, route)
	}
}

func apiSource(t *testing.T) []*ast.File {
	t.Helper()
	paths, err := filepath.Glob("../../internal/api/*.go")
	require.NoError(t, err)
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, err)
		files = append(files, file)
	}
	require.NotEmpty(t, files)
	return files
}

func text(e ast.Expr) string {
	if lit, ok := e.(*ast.BasicLit); ok {
		s, _ := strconv.Unquote(lit.Value)
		return s
	}
	return ""
}

// jsonFields returns the type of each field of a struct in internal/api, by its json tag.
func jsonFields(t *testing.T, source []*ast.File, name string) map[string]string {
	t.Helper()
	fields := map[string]string{}
	for _, file := range source {
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok || spec.Name.Name != name {
				return true
			}
			for _, f := range spec.Type.(*ast.StructType).Fields.List {
				fields[reflect.StructTag(text(f.Tag)).Get("json")] = types.ExprString(f.Type)
			}
			return false
		})
	}
	require.NotEmpty(t, fields, "%s is not in internal/api any more", name)
	return fields
}

// ourFields is jsonFields for a struct here. A time is a string in JSON, and a bool that may be missing is still a bool.
func ourFields(s reflect.Type) map[string]string {
	fields := map[string]string{}
	for _, f := range reflect.VisibleFields(s) {
		if f.IsExported() {
			fields[f.Tag.Get("json")] = strings.NewReplacer("time.Time", "string", "*bool", "bool").Replace(f.Type.String())
		}
	}
	return fields
}
