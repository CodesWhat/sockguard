package contract_test

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Reason codes are found by following values backwards from the places that
// hold them. A string variable, field or parameter named like a reason code is
// a carrier, and so is the value beside a "reason_code" log key. Whatever is
// written to a carrier has to be a constant, which is collected, or another
// variable or function result, which becomes a carrier too. Anything else
// fails the test, so a code can't reach a carrier unseen.

var carrierName = regexp.MustCompile(`(?i)(reason_?codes?|deny_?code)$`)

type namedField struct{ pkg, typ, field string }

// reasonFields hold reason codes under a name that doesn't say so.
var reasonFields = []namedField{
	{"/app/internal/filter", "holdResponse", "Reason"},         // approval refusal body
	{"/app/internal/ratelimit", "ThrottleResponse", "Reason"},  // throttle refusal body
	{"/app/internal/logging", "ApprovalAudit", "Reason"},       // approval audit record
	{"/app/internal/logging", "auditApprovalRecord", "Reason"}, // the same, as written
}

// proseFields hold free text that sometimes repeats a code already collected.
var proseFields = []namedField{
	{"/app/internal/logging", "RequestMeta", "Reason"},
}

// passThrough return their first argument, changed at most in how it's stored
// or escaped.
var passThrough = []string{"strings.Clone", "/app/internal/logging.SafeString"}

type funcResult struct {
	fn    *types.Func
	index int
}

type reasonScan struct {
	*module
	carriers map[*types.Var]bool
	results  map[funcResult]bool
	// stems are the fields a code is assembled from, with the constants
	// written to each.
	stems  map[*types.Var]map[string]bool
	bodies map[*types.Func]bool
	local  map[*types.Package]bool
	codes  map[string]bool
	// others are the writes to fields that aren't carriers.
	others   []fieldWrite
	prose    map[*types.Var]bool
	problems map[string]bool
	changed  bool
}

type fieldWrite struct {
	field *types.Var
	value ast.Expr
}

func (s *reasonScan) problem(pos token.Pos, format string, args ...any) {
	s.problems[s.fset.Position(pos).String()+": "+fmt.Sprintf(format, args...)] = true
}

func isString(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

func (s *reasonScan) isCarrier(v *types.Var) bool {
	if v == nil {
		return false
	}
	v = v.Origin()
	return s.carriers[v] || (carrierName.MatchString(v.Name()) && isString(v.Type()))
}

func (s *reasonScan) promote(v *types.Var) {
	if !s.isCarrier(v) {
		s.carriers[v.Origin()] = true
		s.changed = true
	}
}

// varOf returns the variable or field expr names, or nil.
func (s *reasonScan) varOf(expr ast.Expr) *types.Var {
	var obj types.Object
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if obj = s.info.Defs[e]; obj == nil {
			obj = s.info.Uses[e]
		}
	case *ast.SelectorExpr:
		obj = s.info.Uses[e.Sel]
	}
	v, _ := obj.(*types.Var)
	return v
}

func calleeIdent(fun ast.Expr) *ast.Ident {
	switch e := ast.Unparen(fun).(type) {
	case *ast.Ident:
		return e
	case *ast.SelectorExpr:
		return e.Sel
	case *ast.IndexExpr:
		return calleeIdent(e.X)
	case *ast.IndexListExpr:
		return calleeIdent(e.X)
	}
	return nil
}

func (s *reasonScan) callee(call *ast.CallExpr) *types.Func {
	ident := calleeIdent(call.Fun)
	if ident == nil {
		return nil
	}
	fn, _ := s.info.Uses[ident].(*types.Func)
	if fn == nil {
		return nil
	}
	return fn.Origin()
}

func (s *reasonScan) constantString(expr ast.Expr) (string, bool) {
	value := s.info.Types[expr].Value
	if value == nil || value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(value), true
}

// promoteResult marks result index of the function call invokes.
func (s *reasonScan) promoteResult(call *ast.CallExpr, index int) {
	fn := s.callee(call)
	if fn == nil || !s.bodies[fn] {
		s.problem(call.Pos(), "a reason code comes from a call the scan can't follow: %s", types.ExprString(call))
		return
	}
	if key := (funcResult{fn, index}); !s.results[key] {
		s.results[key] = true
		s.changed = true
	}
}

// source accounts for a value written to a carrier.
func (s *reasonScan) source(expr ast.Expr) {
	expr = ast.Unparen(expr)
	if s.info.Types[expr].IsNil() {
		return
	}
	if code, ok := s.constantString(expr); ok {
		if code != "" {
			s.codes[code] = true
		}
		return
	}
	switch e := expr.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		if v := s.varOf(e); v != nil && (s.isCarrier(v) || s.local[v.Pkg()]) {
			s.promote(v)
			return
		}
	case *ast.CallExpr:
		if s.info.Types[e.Fun].IsType() {
			s.source(e.Args[0])
			return
		}
		if fn := s.callee(e); fn != nil && slices.ContainsFunc(passThrough, func(name string) bool {
			return strings.HasSuffix(fn.FullName(), name)
		}) {
			s.source(e.Args[0])
			return
		}
		s.promoteResult(e, 0)
		return
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			s.assembled(e)
			return
		}
	}
	s.problem(expr.Pos(), "a reason code is built in a way the scan can't follow: %s", types.ExprString(expr))
}

// assembled expands a concatenation of constants and stem fields.
func (s *reasonScan) assembled(expr ast.Expr) {
	codes := []string{""}
	var expand func(ast.Expr) bool
	expand = func(part ast.Expr) bool {
		part = ast.Unparen(part)
		var values []string
		if value, ok := s.constantString(part); ok {
			values = []string{value}
		} else if binary, ok := part.(*ast.BinaryExpr); ok && binary.Op == token.ADD {
			return expand(binary.X) && expand(binary.Y)
		} else if v := s.varOf(part); v != nil && v.IsField() && strings.HasSuffix(v.Name(), "Stem") {
			if s.stems[v] == nil {
				s.stems[v] = map[string]bool{}
				s.changed = true
			}
			values = slices.Sorted(maps.Keys(s.stems[v]))
		} else {
			return false
		}
		next := []string{}
		for _, code := range codes {
			for _, value := range values {
				next = append(next, code+value)
			}
		}
		codes = next
		return true
	}
	if !expand(expr) {
		s.problem(expr.Pos(), "a reason code is assembled from something other than constants and a ...Stem field: %s", types.ExprString(expr))
		return
	}
	for _, code := range codes {
		s.codes[code] = true
	}
}

// write accounts for value being stored in v.
func (s *reasonScan) write(v *types.Var, value ast.Expr) {
	if v == nil {
		return
	}
	if values := s.stems[v.Origin()]; values != nil {
		stem, ok := s.constantString(value)
		if !ok {
			s.problem(value.Pos(), "%s is part of a reason code and has to be a constant", v.Name())
		} else if !values[stem] {
			values[stem] = true
			s.changed = true
		}
		return
	}
	if s.isCarrier(v) {
		s.source(value)
	} else if v.IsField() && s.local[v.Pkg()] {
		s.others = append(s.others, fieldWrite{v, value})
	}
}

// writeTuple accounts for target i taking result i of value.
func (s *reasonScan) writeTuple(targets []ast.Expr, value ast.Expr) {
	for i, target := range targets {
		if !s.isCarrier(s.varOf(target)) {
			continue
		}
		if call, ok := ast.Unparen(value).(*ast.CallExpr); ok {
			s.promoteResult(call, i)
		} else {
			s.problem(value.Pos(), "a reason code comes from something other than a call: %s", types.ExprString(value))
		}
	}
}

// pairs accounts for the value beside a "reason_code" key in a list.
func (s *reasonScan) pairs(list []ast.Expr) {
	for i := 0; i+1 < len(list); i++ {
		if key, ok := s.constantString(list[i]); ok && (key == "reason_code" || strings.HasSuffix(key, ".reason_code")) {
			s.source(list[i+1])
		}
	}
}

func (s *reasonScan) call(call *ast.CallExpr) {
	if s.info.Types[call.Fun].IsType() {
		return
	}
	s.pairs(call.Args)
	sig, ok := s.info.TypeOf(call.Fun).Underlying().(*types.Signature)
	if !ok || sig.Params().Len() == 0 {
		return
	}
	// f(g()) spreads g's results over f's parameters.
	if len(call.Args) == 1 {
		if _, spread := s.info.TypeOf(call.Args[0]).(*types.Tuple); spread {
			for i := range sig.Params().Len() {
				if s.isCarrier(sig.Params().At(i)) {
					s.problem(call.Pos(), "a reason code is passed through a spread call")
				}
			}
			return
		}
	}
	for i, arg := range call.Args {
		s.write(sig.Params().At(min(i, sig.Params().Len()-1)), arg)
	}
}

func (s *reasonScan) composite(lit *ast.CompositeLit) {
	t := s.info.TypeOf(lit).Underlying()
	if pointer, ok := t.(*types.Pointer); ok {
		t = pointer.Elem().Underlying()
	}
	structType, isStruct := t.(*types.Struct)
	if !isStruct {
		s.pairs(lit.Elts)
	}
	for i, element := range lit.Elts {
		if pair, ok := element.(*ast.KeyValueExpr); ok {
			if isStruct {
				field, _ := s.info.Uses[pair.Key.(*ast.Ident)].(*types.Var)
				s.write(field, pair.Value)
			} else if key, ok := s.constantString(pair.Key); ok && key == "reason_code" {
				s.source(pair.Value)
			}
		} else if isStruct {
			s.write(structType.Field(i), element)
		}
	}
}

func (s *reasonScan) returns(ret *ast.ReturnStmt, stack []ast.Node) {
	var fn *types.Func
	var sig *types.Signature
	for i := len(stack) - 1; i >= 0 && sig == nil; i-- {
		switch f := stack[i].(type) {
		case *ast.FuncDecl:
			fn = s.info.Defs[f.Name].(*types.Func)
			sig = fn.Type().(*types.Signature)
		case *ast.FuncLit:
			sig = s.info.TypeOf(f).(*types.Signature)
		}
	}
	for i := range sig.Results().Len() {
		result := sig.Results().At(i)
		if !s.isCarrier(result) && (fn == nil || !s.results[funcResult{fn, i}]) {
			continue
		}
		switch {
		case len(ret.Results) == 0:
			s.promote(result)
		case len(ret.Results) == sig.Results().Len():
			s.source(ret.Results[i])
		case len(ret.Results) == 1:
			if call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr); ok {
				s.promoteResult(call, i)
			}
		}
	}
}

func (s *reasonScan) node(n ast.Node, stack []ast.Node) {
	switch n := n.(type) {
	case *ast.AssignStmt:
		for _, target := range n.Lhs {
			if s.isCarrier(s.varOf(target)) && n.Tok != token.ASSIGN && n.Tok != token.DEFINE {
				s.problem(n.Pos(), "a reason code is changed in place")
			}
		}
		if len(n.Lhs) != len(n.Rhs) {
			s.writeTuple(n.Lhs, n.Rhs[0])
			return
		}
		for i, target := range n.Lhs {
			if index, ok := target.(*ast.IndexExpr); ok {
				if key, ok := s.constantString(index.Index); ok && key == "reason_code" {
					s.source(n.Rhs[i])
				}
				continue
			}
			s.write(s.varOf(target), n.Rhs[i])
		}
	case *ast.ValueSpec:
		var targets []ast.Expr
		for _, name := range n.Names {
			targets = append(targets, name)
		}
		if len(n.Values) == len(n.Names) {
			for i, target := range targets {
				s.write(s.varOf(target), n.Values[i])
			}
		} else if len(n.Values) == 1 {
			s.writeTuple(targets, n.Values[0])
		}
	case *ast.RangeStmt:
		for _, target := range []ast.Expr{n.Key, n.Value} {
			if target != nil && s.isCarrier(s.varOf(target)) {
				s.problem(n.Pos(), "a reason code comes from a range statement")
			}
		}
	case *ast.UnaryExpr:
		if n.Op == token.AND && s.isCarrier(s.varOf(n.X)) {
			s.problem(n.Pos(), "a reason code is written through a pointer")
		}
	case *ast.CallExpr:
		s.call(n)
	case *ast.CompositeLit:
		s.composite(n)
	case *ast.ReturnStmt:
		s.returns(n, stack)
	}
}

// checkDispatch fails when a function with a carrier parameter can be called
// by a route the scan doesn't see: as a value, or through an interface.
func (s *reasonScan) checkDispatch() {
	called := map[*ast.Ident]bool{}
	interfaceMethods := map[string]bool{}
	for _, pkg := range s.packages {
		for _, file := range pkg.files {
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if ident := calleeIdent(n.Fun); ident != nil {
						called[ident] = true
					}
				case *ast.InterfaceType:
					for _, method := range n.Methods.List {
						for _, name := range method.Names {
							interfaceMethods[name.Name] = true
						}
					}
				}
				return true
			})
		}
	}
	hasCarrierParam := func(sig *types.Signature) bool {
		for i := range sig.Params().Len() {
			if s.isCarrier(sig.Params().At(i)) {
				return true
			}
		}
		return false
	}
	watched := map[types.Object]bool{}
	for _, pkg := range s.packages {
		for _, file := range pkg.files {
			ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
				switch n := n.(type) {
				case *ast.FuncDecl:
					fn := s.info.Defs[n.Name].(*types.Func)
					if sig := fn.Type().(*types.Signature); hasCarrierParam(sig) {
						watched[fn] = true
						if sig.Recv() != nil && interfaceMethods[fn.Name()] {
							s.problem(n.Pos(), "%s takes a reason code and can be called through an interface", fn.Name())
						}
					}
				case *ast.FuncLit:
					if !hasCarrierParam(s.info.TypeOf(n).(*types.Signature)) {
						return true
					}
					if assign, ok := stack[len(stack)-1].(*ast.AssignStmt); ok {
						if v := s.varOf(assign.Lhs[slices.Index(assign.Rhs, ast.Expr(n))]); v != nil {
							watched[v] = true
							return true
						}
					}
					s.problem(n.Pos(), "a function literal that takes a reason code has to be assigned to a variable and called by name")
				}
				return true
			})
		}
	}
	for ident, obj := range s.info.Uses {
		if watched[obj] && !called[ident] {
			s.problem(ident.Pos(), "%s takes a reason code and is used as a value, so its callers can't be checked", ident.Name)
		}
	}
}

func (s *reasonScan) collectBodies() {
	for _, pkg := range s.packages {
		s.local[pkg.types] = true
		for _, file := range pkg.files {
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.FuncDecl:
					if n.Body != nil {
						s.bodies[s.info.Defs[n.Name].(*types.Func)] = true
					}
				case *ast.Field:
					if n.Tag != nil && strings.HasPrefix(reflect.StructTag(strings.Trim(n.Tag.Value, "`")).Get("json"), "reason_code") {
						for _, name := range n.Names {
							s.carriers[s.info.Defs[name].(*types.Var)] = true
						}
					}
				}
				return true
			})
		}
	}
}

func (s *reasonScan) prepare(t *testing.T) {
	t.Helper()
	s.collectBodies()
	for _, want := range reasonFields {
		if field := s.field(t, want); field != nil {
			s.carriers[field] = true
		}
	}
	for _, want := range proseFields {
		if field := s.field(t, want); field != nil {
			s.prose[field] = true
		}
	}
}

func (s *reasonScan) field(t *testing.T, want namedField) *types.Var {
	t.Helper()
	for _, pkg := range s.packages {
		if !strings.HasSuffix(pkg.path, want.pkg) {
			continue
		}
		obj := pkg.types.Scope().Lookup(want.typ)
		if obj == nil {
			continue
		}
		fields, ok := obj.Type().Underlying().(*types.Struct)
		if !ok {
			continue
		}
		for i := range fields.NumFields() {
			if fields.Field(i).Name() == want.field {
				return fields.Field(i)
			}
		}
	}
	t.Errorf("the scan names %s.%s in %s, which doesn't exist", want.typ, want.field, want.pkg)
	return nil
}

// checkFields fails on a field that is handed a reason code and isn't a
// carrier, so its other writes go unchecked. It knows a code by a carrier
// value, or by a constant spelled like one the scan already has.
func (s *reasonScan) checkFields() {
	for _, write := range s.others {
		value := ast.Unparen(write.value)
		if call, ok := value.(*ast.CallExpr); ok && s.info.Types[call.Fun].IsType() {
			value = ast.Unparen(call.Args[0])
		}
		code, constant := s.constantString(value)
		known := constant && strings.Contains(code, "_") && s.codes[code]
		if s.prose[write.field.Origin()] || constant && !known || !constant && !s.isCarrier(s.varOf(value)) {
			continue
		}
		s.problem(value.Pos(), "field %s is handed a reason code: name it like one or list it in reasonFields", write.field.Name())
	}
}

// checkDeclared fails when a constant named as a reason code never reaches a
// carrier: it's dead, or the scan has a blind spot.
func (s *reasonScan) checkDeclared() {
	declared := regexp.MustCompile(`^[Rr]easonCode`)
	for _, pkg := range s.packages {
		for _, name := range pkg.types.Scope().Names() {
			c, ok := pkg.types.Scope().Lookup(name).(*types.Const)
			if !ok || !declared.MatchString(name) || !isString(c.Type()) {
				continue
			}
			if code := constant.StringVal(c.Val()); !s.codes[code] {
				s.problem(c.Pos(), "%s = %q is declared, but the scan never sees it written anywhere", name, code)
			}
		}
	}
}

// checkText fails on a reason code written inside a longer string, and on a
// file the linux build leaves out that deals in reason codes.
func (s *reasonScan) checkText(t *testing.T) {
	t.Helper()
	embedded := regexp.MustCompile(`reason_code\\?["']?\s*[:=]\s*\\?["']?[a-z]`)
	offPlatform := regexp.MustCompile(`(?i)reason_?code|deny_?code|SetDenied|SetWouldDeny`)
	for _, pkg := range s.packages {
		for _, file := range pkg.files {
			ast.Inspect(file, func(n ast.Node) bool {
				if expr, ok := n.(ast.Expr); ok {
					if value, ok := s.constantString(expr); ok && embedded.MatchString(value) {
						s.problem(expr.Pos(), "a reason code is written inside a string")
					}
				}
				return true
			})
		}
		for _, path := range pkg.ignored {
			file, err := parser.ParseFile(s.fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					if offPlatform.MatchString(n.Name) {
						s.problem(n.Pos(), "a file outside the linux build uses %s, which the scan doesn't read", n.Name)
					}
				case *ast.BasicLit:
					if offPlatform.MatchString(n.Value) {
						s.problem(n.Pos(), "a file outside the linux build names a reason code, which the scan doesn't read")
					}
				}
				return true
			})
		}
	}
}

func newReasonScan(m *module) *reasonScan {
	return &reasonScan{
		module:   m,
		carriers: map[*types.Var]bool{},
		results:  map[funcResult]bool{},
		stems:    map[*types.Var]map[string]bool{},
		bodies:   map[*types.Func]bool{},
		local:    map[*types.Package]bool{},
		prose:    map[*types.Var]bool{},
	}
}

func (s *reasonScan) run() {
	// Each pass can find more carriers, whose own writes the next pass checks.
	for s.changed = true; s.changed; {
		s.changed = false
		s.codes, s.problems, s.others = map[string]bool{}, map[string]bool{}, nil
		for _, pkg := range s.packages {
			for _, file := range pkg.files {
				ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
					s.node(n, stack)
					return true
				})
			}
		}
	}
}

func reasonCodes(t *testing.T) []string {
	t.Helper()
	s := newReasonScan(load(t))
	s.prepare(t)
	s.run()
	s.checkDispatch()
	s.checkFields()
	s.checkDeclared()
	s.checkText(t)
	for field, values := range s.stems {
		if len(values) == 0 {
			s.problem(field.Pos(), "%s is part of a reason code and nothing writes it", field.Name())
		}
	}
	for _, problem := range slices.Sorted(maps.Keys(s.problems)) {
		t.Error(problem)
	}
	return slices.Sorted(maps.Keys(s.codes))
}

// A code can leave a function through a named result and a bare return.
func TestReasonScanBareReturn(t *testing.T) {
	m := &module{fset: token.NewFileSet(), info: newTypesInfo()}
	file, err := parser.ParseFile(m.fset, "p.go", `package p

func code() (result string) {
	result = "bare_return_code"
	return
}

var reasonCode = code()
`, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := new(types.Config).Check("p", m.fset, []*ast.File{file}, m.info)
	if err != nil {
		t.Fatal(err)
	}
	m.packages = []*sourcePackage{{path: "p", types: pkg, files: []*ast.File{file}}}
	s := newReasonScan(m)
	s.collectBodies()
	s.run()
	if !s.codes["bare_return_code"] || len(s.problems) > 0 {
		t.Errorf("codes = %v, problems = %v", s.codes, s.problems)
	}
}

func TestReasonCodes(t *testing.T) {
	codes := reasonCodes(t)
	// One code from each way the scan finds them, so a route that stops
	// matching fails here and not as a list of lines to remove.
	for _, anchor := range []string{
		"no_matching_allow_rule",                     // constant
		"admin_approval_not_found",                   // literal argument
		"buildkit_policy_denied",                     // literal through a struct field
		"rate_limit_exceeded",                        // typed constant through a conversion
		"owner_libpod_manifest_write_unscopeable",    // assembled from a stem
		"visibility_libpod_show_mounted_unscopeable", // assembled from a stem
		"unknown",      // function result
		"stale_digest", // field listed in reasonFields
		"audit_unavailable",
	} {
		if !slices.Contains(codes, anchor) {
			t.Errorf("the scan no longer finds %q", anchor)
		}
	}
	lines := make([]string, len(codes))
	for i, code := range codes {
		if !regexp.MustCompile(`^[a-z0-9_]+$`).MatchString(code) {
			t.Errorf("%q doesn't look like a reason code", code)
		}
		lines[i] = "reason_code " + code
	}
	check(t, lines, "reason_code")
}
