package contract_test

import (
	"go/ast"
	"go/constant"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/contract"
)

func check(t *testing.T, lines []string, kind string) {
	t.Helper()
	if err := contract.Check(repo, lines, kind); err != nil {
		t.Error(err)
	}
}

// Every kind here has a test that compares it, so a line can't sit unchecked.
func TestContractFile(t *testing.T) {
	lines, err := contract.Lines(repo)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{"command", "exit", "flag", "metric", "reason_code", "schema", "schema_field", "schema_value"}
	seen := map[string]bool{}
	removed := map[string]bool{}
	for _, line := range lines {
		kind, _, _ := strings.Cut(line, " ")
		if kind == "removed" {
			fact, ok := contract.Removed(line)
			if factKind, _, _ := strings.Cut(fact, " "); !ok || !slices.Contains(kinds, factKind) {
				t.Errorf("write %q as \"removed <line> -- <reason>\"", line)
			}
			if removed[fact] {
				t.Errorf("%q is removed twice", fact)
			}
			removed[fact] = true
			continue
		}
		if !slices.Contains(kinds, kind) {
			t.Errorf("unknown kind in %q", line)
		}
		seen[kind] = true
	}
	for _, kind := range kinds {
		if !seen[kind] {
			t.Errorf("no %s lines", kind)
		}
	}
	if !slices.IsSorted(lines) {
		t.Error("the lines aren't sorted")
	}
	if len(slices.Compact(slices.Clone(lines))) != len(lines) {
		t.Error("a line is repeated")
	}
}

func TestSchemas(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join(repo, "website", "public", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			lines = append(lines, "schema "+entry.Name())
		}
	}
	if len(lines) == 0 {
		t.Fatal("no schemas found")
	}
	check(t, lines, "schema")
}

// exitMeanings says what each non-zero exit code means.
var exitMeanings = map[int64]string{1: "error"}

// The exit codes are the arguments of every os.Exit call, and of calls through
// a variable holding os.Exit.
func TestExitCodes(t *testing.T) {
	m := load(t)
	exits := map[types.Object]bool{}
	var values []ast.Expr
	allowed := map[*ast.Ident]bool{}
	isExit := func(obj types.Object) bool {
		fn, ok := obj.(*types.Func)
		return ok && fn.FullName() == "os.Exit"
	}
	ident := func(expr ast.Expr) *ast.Ident {
		switch e := ast.Unparen(expr).(type) {
		case *ast.Ident:
			return e
		case *ast.SelectorExpr:
			return e.Sel
		}
		return nil
	}
	inspect := func(visit func(ast.Node)) {
		for _, pkg := range m.packages {
			for _, file := range pkg.files {
				ast.Inspect(file, func(n ast.Node) bool {
					visit(n)
					return true
				})
			}
		}
	}
	inspect(func(n ast.Node) {
		if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Names) == len(spec.Values) {
			for i, value := range spec.Values {
				if id := ident(value); id != nil && isExit(m.info.Uses[id]) {
					exits[m.info.Defs[spec.Names[i]]] = true
					allowed[id] = true
				}
			}
		}
	})
	inspect(func(n ast.Node) {
		if call, ok := n.(*ast.CallExpr); ok {
			if id := ident(call.Fun); id != nil && (isExit(m.info.Uses[id]) || exits[m.info.Uses[id]]) {
				allowed[id] = true
				values = append(values, call.Args[0])
			}
		}
	})
	for id, obj := range m.info.Uses {
		if (isExit(obj) || exits[obj]) && !allowed[id] {
			t.Errorf("%s: os.Exit is used in a way the scan can't follow", m.fset.Position(id.Pos()))
		}
		if fn, ok := obj.(*types.Func); ok && fn.Pkg() != nil && fn.Pkg().Path() == "log" && strings.HasPrefix(fn.Name(), "Fatal") {
			t.Errorf("%s: log.%s exits where the scan can't see it", m.fset.Position(id.Pos()), fn.Name())
		}
	}
	if len(values) == 0 {
		t.Fatal("the scan no longer finds an os.Exit call")
	}
	lines := []string{"exit 0 success"}
	for _, expr := range values {
		value := m.info.Types[expr].Value
		if value == nil {
			t.Errorf("%s: the exit code isn't a constant", m.fset.Position(expr.Pos()))
			continue
		}
		code, _ := constant.Int64Val(value)
		meaning, ok := exitMeanings[code]
		if !ok {
			t.Errorf("%s: give exit code %d a meaning in exitMeanings", m.fset.Position(expr.Pos()), code)
		}
		lines = append(lines, "exit "+strconv.FormatInt(code, 10)+" "+meaning)
	}
	check(t, lines, "exit")
}
