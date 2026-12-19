package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// The certified startup surface must not expose a boolean release capability:
// a ready bit without the reloaded durable vector is not an authorization.
func TestCertifiedStartupReleaseSurfaceRequiresOpaquePermit(t *testing.T) {
	path := filepath.Join("activation_runtime.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Name.Name == "applyCertifiedStartupVotingGate" {
			if fn.Type.Params == nil || len(fn.Type.Params.List) != 3 {
				t.Fatalf("certified startup gate must take (engines, ready, opaque permit); got %d parameters", len(fn.Type.Params.List))
			}
		}
		if fn.Name.Name == "SetStartupRelease" {
			t.Fatal("boolean SetStartupRelease capability must not exist in certified runtime")
		}
	}
}
