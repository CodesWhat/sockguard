package route

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// adHocAllowlist names every non-test file outside this package that still
// compares against a path literal, with how many hits it may carry and why.
// A reason starting "nonroute:" is a hit that was never a route and stays; the
// rest are route classifiers still waiting on the table. The count is exact: a new hit fails the test, and so does a removed one that
// leaves the entry stale, so the list only shrinks.
var adHocAllowlist = map[string]struct {
	count  int
	reason string
}{
	"internal/buildkitrunner/run.go":              {3, "nonroute: buildkit gRPC method paths on the runner side, not Docker API routes"},
	"internal/cmd/rule_reachability.go":           {2, "nonroute: compares a configured rule glob (the /** glob), not a request path"},
	"internal/config/compat.go":                   {1, "nonroute: matches the Tecnativa compat rule pattern string for linuxserver exec"},
	"internal/filter/inspect_hook.go":             {1, "nonroute: buildkit gRPC service prefix inside the buildkit inspector, not a Docker API route"},
	"internal/filter/rules.go":                    {2, "nonroute: compares a configured rule glob (the /** glob), not a request path"},
	"internal/filter/tmpfs_options.go":            {2, "nonroute: compares a container tmpfs destination (/dev), not a request path"},
	"internal/apipath/apipath.go":                 {1, "fallback: apipath owns the pre-table node-update predicate; route parity test pins it to the table"},
	"internal/apipath/hijack.go":                  {1, "fallback: apipath owns the pre-table exec-start predicate; route parity test pins it to the table"},
	"internal/filter/buildkit.go":                 {2, "pending: /session and /grpc hijack paths; no table row to key on yet"},
	"internal/filter/container_create.go":         {1, "pending: inspector entry guard compares the create path; callers already dispatch on Hook"},
	"internal/filter/container_remove.go":         {1, "pending: container-prefix check; needs the R12e one-prefix fix to move"},
	"internal/filter/image_pull.go":               {1, "pending: inspector entry guard compares the pull path"},
	"internal/filter/middleware.go":               {2, "pending: secrets prefix and swarm unlockkey check in the response-capture gate"},
	"internal/filter/mutation.go":                 {1, "pending: services/create check in the mutation inspector"},
	"internal/filter/network.go":                  {2, "pending: networks/create comparisons"},
	"internal/filter/plugin.go":                   {6, "pending: plugin pull/create/upgrade/set classifiers; moves with R12c plugin upgrade identifier"},
	"internal/filter/podman_volume_filters.go":    {1, "pending: volumes/prune comparison"},
	"internal/filter/resource_limit_guard.go":     {3, "pending: build and services path checks"},
	"internal/filter/service.go":                  {2, "pending: services create and prefix classifiers"},
	"internal/filter/volume.go":                   {2, "pending: volumes/create and volumes prefix classifiers; moves with R12a"},
	"internal/ownership/image_batch.go":           {2, "pending: image get/export batch classifier"},
	"internal/ownership/image_push.go":            {2, "pending: image push classifier; moves with R12b"},
	"internal/ownership/image_tag.go":             {1, "pending: image tag suffix classifier; moves with R12b"},
	"internal/ownership/implicit_volumes.go":      {1, "pending: volumes/prune comparison"},
	"internal/ownership/middleware.go":            {11, "pending: build and create-family comparisons in the body-inspection switch"},
	"internal/ownership/network_attachments.go":   {1, "pending: networks list comparison"},
	"internal/ownership/paths.go":                 {1, "pending: nodes list comparison"},
	"internal/ownership/system_data_usage.go":     {1, "pending: volume create comparison"},
	"internal/ownership/unrouted_paths.go":        {11, "fallback: the unrouted-path resolver for paths the table has no row for"},
	"internal/proxy/route_class.go":               {4, "pending: libpod prefix classes (images, play, pods, system) in the upstream-deadline class"},
	"internal/responsefilter/filter.go":           {8, "pending: which responses get redacted; list endpoints still compared by path"},
	"internal/responsefilter/scoped_summaries.go": {1, "pending: images/json comparison"},
	"internal/visibility/identity_pin.go":         {4, "pending: image get and attach suffix classifiers"},
	"internal/visibility/middleware.go":           {4, "pending: list endpoint and exists suffix comparisons"},
}

// ratchetSkipDirs are the directories the ratchet does not read. The route
// package owns the table, and the differential oracle stays independent of it.
var ratchetSkipDirs = map[string]bool{
	"route":        true,
	"differential": true,
}

// TestNoAdHocPathClassifiers fails when production code outside the route
// table classifies a request path with a string-literal comparison: HasPrefix,
// HasSuffix or Contains against a "/..." literal, or == and != against one.
func TestNoAdHocPathClassifiers(t *testing.T) {
	root := filepath.Join("..", "..")
	got := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if ratchetSkipDirs[d.Name()] || d.Name() == "testdata" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(path)
		rel = strings.TrimPrefix(rel, "../../")
		for _, hit := range adHocHits(fset, file) {
			got[rel] = append(got[rel], hit)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	files := map[string]bool{}
	for f := range got {
		files[f] = true
	}
	for f := range adHocAllowlist {
		files[f] = true
	}
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		allowed, listed := adHocAllowlist[f]
		hits := got[f]
		switch {
		case listed && allowed.reason == "":
			t.Errorf("%s: allowlist entry has no reason", f)
		case len(hits) != allowed.count:
			t.Errorf("%s: %d path-literal classifiers, allowlist says %d (%s):\n  %s",
				f, len(hits), allowed.count, allowed.reason, strings.Join(hits, "\n  "))
		}
	}
}

// adHocHits returns "line: call" for each path-literal classifier in file.
func adHocHits(fset *token.FileSet, file *ast.File) []string {
	var hits []string
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "strings" {
				return true
			}
			switch sel.Sel.Name {
			case "HasPrefix", "HasSuffix", "Contains":
			default:
				return true
			}
			for _, arg := range x.Args {
				if isPathLiteral(arg) {
					hits = append(hits, fmt.Sprintf("%d: strings.%s", fset.Position(x.Pos()).Line, sel.Sel.Name))
					break
				}
			}
		case *ast.BinaryExpr:
			if x.Op != token.EQL && x.Op != token.NEQ {
				return true
			}
			if isPathLiteral(x.X) || isPathLiteral(x.Y) {
				hits = append(hits, fmt.Sprintf("%d: %s", fset.Position(x.Pos()).Line, x.Op))
			}
		}
		return true
	})
	return hits
}

func isPathLiteral(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	// A bare "/" is the absolute-path check or the segment separator, never a
	// route: a normalized request path is already absolute and a route needs a
	// name after the slash.
	return err == nil && len(s) > 1 && strings.HasPrefix(s, "/")
}
