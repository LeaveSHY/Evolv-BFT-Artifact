package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"runtime"
	"testing"
)

func productionSourceFile(t *testing.T, name string) (*ast.File, *token.FileSet) {
	t.Helper()
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join(filepath.Dir(sourceFile), name), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return file, fset
}

func functionByName(t *testing.T, file *ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name != nil && fn.Name.Name == name {
			return fn
		}
	}
	t.Fatalf("function %s not found", name)
	return nil
}

func selectorChain(expr ast.Expr) []string {
	var out []string
	for {
		switch current := expr.(type) {
		case *ast.SelectorExpr:
			if current.Sel == nil {
				return nil
			}
			out = append([]string{current.Sel.Name}, out...)
			expr = current.X
		case *ast.Ident:
			return append([]string{current.Name}, out...)
		default:
			return nil
		}
	}
}

func callChain(call *ast.CallExpr) []string {
	if call == nil {
		return nil
	}
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		return selectorChain(fn)
	case *ast.Ident:
		return []string{fn.Name}
	default:
		return nil
	}
}

func hasCall(fn *ast.FuncDecl, predicate func([]string) bool) bool {
	found := false
	if fn == nil || fn.Body == nil {
		return false
	}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && predicate(callChain(call)) {
			found = true
			return false
		}
		return !found
	})
	return found
}

func callPosition(fn *ast.FuncDecl, fset *token.FileSet, predicate func([]string) bool) token.Pos {
	if fn == nil || fn.Body == nil {
		return token.NoPos
	}
	var position token.Pos
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && predicate(callChain(call)) {
			position = call.Pos()
			return false
		}
		return position == token.NoPos
	})
	return position
}

func TestRuntimeActivationConstructorDoesNotRecoverBeforeStartupPermit(t *testing.T) {
	file, _ := productionSourceFile(t, "activation_runtime.go")
	constructor := functionByName(t, file, "newRuntimeActivationAuthority")
	if hasCall(constructor, func(chain []string) bool {
		return len(chain) >= 2 && chain[len(chain)-1] == "Recover" && chain[len(chain)-2] == "coordinator"
	}) {
		t.Fatal("newRuntimeActivationAuthority invokes coordinator.Recover before the durable startup permit exists")
	}
}

func TestProductionRecoveryFollowsPermitAndSealedWiring(t *testing.T) {
	file, fset := productionSourceFile(t, "main.go")
	mainFn := functionByName(t, file, "main")
	recoverPos := callPosition(mainFn, fset, func(chain []string) bool {
		return len(chain) >= 3 && chain[len(chain)-1] == "Recover" && chain[len(chain)-2] == "coordinator"
	})
	permitPos := callPosition(mainFn, fset, func(chain []string) bool {
		return len(chain) >= 2 && chain[len(chain)-1] == "NewStartupReleasePermit"
	})
	sealPos := callPosition(mainFn, fset, func(chain []string) bool {
		return len(chain) >= 2 && chain[len(chain)-1] == "SealStartupConfiguration"
	})
	if recoverPos == token.NoPos {
		t.Fatal("production main.go has no coordinator recovery call")
	}
	if permitPos == token.NoPos || recoverPos <= permitPos {
		t.Fatalf("coordinator recovery must follow durable V2 permit construction (recover=%v permit=%v)", recoverPos, permitPos)
	}
	if sealPos == token.NoPos || recoverPos <= sealPos {
		t.Fatalf("coordinator recovery must follow sealed executor/engine wiring (recover=%v seal=%v)", recoverPos, sealPos)
	}
}
