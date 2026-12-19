package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"runtime"
	"testing"
)

func productionMainAST(t *testing.T) (*ast.FuncDecl, *token.FileSet) {
	t.Helper()
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join(filepath.Dir(testFile), "main.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse production main.go: %v", err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name != nil && fn.Name.Name == "main" {
			return fn, fset
		}
	}
	t.Fatal("production main.go has no main function")
	return nil, nil
}

func callHasSelector(call *ast.CallExpr, receiver, method string) bool {
	if call == nil {
		return false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel == nil || selector.Sel.Name != method {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	return ok && ident.Name == receiver
}

func callName(call *ast.CallExpr) string {
	if call == nil {
		return ""
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		if fun.Sel != nil {
			return fun.Sel.Name
		}
	}
	return ""
}

func orderedDeliveryGoPosition(mainFn *ast.FuncDecl) token.Pos {
	var position token.Pos
	ast.Inspect(mainFn.Body, func(node ast.Node) bool {
		goStmt, ok := node.(*ast.GoStmt)
		if !ok || goStmt.Call == nil {
			return true
		}
		found := false
		ast.Inspect(goStmt.Call, func(child ast.Node) bool {
			if call, ok := child.(*ast.CallExpr); ok && callName(call) == "NextDelivery" {
				found = true
				return false
			}
			return !found
		})
		if found && position == token.NoPos {
			position = goStmt.Pos()
		}
		return true
	})
	return position
}

func startupReadyAssignmentExists(mainFn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(mainFn.Body, func(node ast.Node) bool {
		assignment, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range assignment.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if ok && ident.Name == "startupReady" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func positiveStartupReadyGuardContainsDelivery(ifStmt *ast.IfStmt) bool {
	condition, ok := ifStmt.Cond.(*ast.Ident)
	if !ok || condition.Name != "startupReady" {
		return false
	}
	found := false
	ast.Inspect(ifStmt.Body, func(node ast.Node) bool {
		goStmt, ok := node.(*ast.GoStmt)
		if !ok || goStmt.Call == nil {
			return true
		}
		ast.Inspect(goStmt.Call, func(child ast.Node) bool {
			if call, ok := child.(*ast.CallExpr); ok && callName(call) == "NextDelivery" {
				found = true
				return false
			}
			return !found
		})
		return true
	})
	return found
}

// This source guard makes the startup fence an ordering contract: the
// orderer must not even start its delivery/apply loop until startupReady has
// been decided.  It is intentionally red against the current production
// ordering and can be removed once the production path is repaired.
func TestCertifiedStartupReadinessPrecedesOrderedDeliveryLoop(t *testing.T) {
	mainFn, _ := productionMainAST(t)
	if !startupReadyAssignmentExists(mainFn) {
		t.Fatal("production main.go no longer computes startupReady")
	}
	deliveryPos := orderedDeliveryGoPosition(mainFn)
	if deliveryPos == token.NoPos {
		t.Fatal("production main.go has no orderer delivery goroutine")
	}
	guarded := false
	ast.Inspect(mainFn.Body, func(node ast.Node) bool {
		if ifStmt, ok := node.(*ast.IfStmt); ok && positiveStartupReadyGuardContainsDelivery(ifStmt) {
			guarded = true
			return false
		}
		return true
	})
	if !guarded {
		t.Fatalf("ordered delivery goroutine is not inside a positive if startupReady guard (delivery=%v)", deliveryPos)
	}
}

// The global production executor consumes DAG-backed ordered blocks.  The
// per-lane Engine resolver is not sufficient; main must bind a resolver to
// the global executor before ordered delivery begins.
func TestProductionMainWiresGlobalExecutorPayloadResolver(t *testing.T) {
	mainFn, _ := productionMainAST(t)
	constructorPos := token.NoPos
	resolverPos := token.NoPos
	resolverValid := false
	var deliveryPos token.Pos
	ast.Inspect(mainFn.Body, func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.CallExpr:
			if callName(current) == "NewProductionExecutor" && constructorPos == token.NoPos {
				constructorPos = current.Pos()
			}
			if callHasSelector(current, "exec", "SetVertexResolver") {
				if len(current.Args) == 1 {
					if ident, ok := current.Args[0].(*ast.Ident); !ok || ident.Name != "nil" {
						resolverValid = true
					}
				}
				if resolverPos == token.NoPos {
					resolverPos = current.Pos()
				}
			}
		case *ast.GoStmt:
			if deliveryPos == token.NoPos && current.Call != nil {
				found := false
				ast.Inspect(current.Call, func(child ast.Node) bool {
					if call, ok := child.(*ast.CallExpr); ok && callName(call) == "NextDelivery" {
						found = true
						return false
					}
					return !found
				})
				if found {
					deliveryPos = current.Pos()
				}
			}
		}
		return true
	})
	if constructorPos == token.NoPos {
		t.Fatal("production main.go no longer constructs NewProductionExecutor")
	}
	if resolverPos == token.NoPos || !resolverValid {
		t.Fatal("global production executor is not wired to a non-nil VertexResolver")
	}
	if resolverPos < constructorPos {
		t.Fatalf("global executor resolver is wired before executor construction (resolver=%v constructor=%v)", resolverPos, constructorPos)
	}
	if deliveryPos != token.NoPos && resolverPos > deliveryPos {
		t.Fatalf("global executor resolver is wired after ordered delivery starts (resolver=%v delivery=%v)", resolverPos, deliveryPos)
	}
}
