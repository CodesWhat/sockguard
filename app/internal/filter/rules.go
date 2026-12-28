package filter

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/glob"
)

// regexpCompileHook is the package-level hook for regexp compilation.
// Tests can swap this to inject errors; production always uses regexp.Compile.
// All tests in this package are sequential (no t.Parallel on tests that swap
// the hook), so no additional synchronization is needed.
var regexpCompileHook = regexp.Compile

// Action represents the result of a rule evaluation.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// ReasonNoMatchingAllowRule is the human-readable reason stamped on the
// default-deny outcome (no rule matched). Exported so the reason-code
// classifier can compare against a constant rather than a magic string;
// changing this string requires updating both this constant and the
// downstream classifier.
const ReasonNoMatchingAllowRule = "no matching allow rule"

// ReasonDivergentPathViews is the reason on a denial for a libpod image-SCP
// request whose canonical and encoded path views reach different rules while
// one of them is a hold. Such a request is not holdable, so it is denied.
const ReasonDivergentPathViews = "request path resolves to different routes under policy"

// Rule represents a single access control rule.
type Rule struct {
	Methods []string
	Pattern string
	Action  Action
	Reason  string
	Index   int
	// Hold marks a deny rule that asks an operator instead of refusing
	// outright (config action: hold). The rule's Action stays ActionDeny, so
	// every site that only knows allow and deny reads a hold as a deny, the
	// fail-closed default. CompileRule rejects Hold on any other Action.
	Hold bool
	// Query constrains the request query: every key must be present and every
	// occurrence of it must match one of its patterns. See CompiledRule.matchesQuery.
	Query map[string][]string
	// QueryKeys, when non-nil, closes the request query on an allow rule: every
	// parameter name in it has to be listed here or be a key of Query. Names
	// compare exactly, after URL decoding. Nil leaves unlisted names alone; an
	// empty non-nil list allows none beyond Query's. CompileRule rejects it on
	// any other Action.
	QueryKeys []string
	// Body constrains the request body: it must be a JSON object carrying each
	// named top-level field with a value matching one of its patterns. See
	// CompiledRule.matchesBody.
	Body map[string][]string
	// OverLimit, on an allow or hold rule, holds a create the profile's limits
	// refuse when it passes with these wider ones. CompileRule rejects it on a
	// plain deny.
	OverLimit *OverLimit
}

type httpMethodMask uint16

const (
	httpMethodMaskGet httpMethodMask = 1 << iota
	httpMethodMaskHead
	httpMethodMaskPost
	httpMethodMaskPut
	httpMethodMaskDelete
	httpMethodMaskPatch
	httpMethodMaskOptions
	httpMethodMaskConnect
	httpMethodMaskTrace
)

type pathMatcherKind uint8

const (
	pathMatcherLiteral pathMatcherKind = iota
	pathMatcherMatchAll
	pathMatcherTrailingDeep
	pathMatcherSegmentGlob
	pathMatcherRegex
)

// CompiledRule is a rule with pre-compiled matchers for efficient evaluation.
type CompiledRule struct {
	methodMask      httpMethodMask
	unknownMethods  []string
	matchAllMethods bool
	matcherKind     pathMatcherKind
	literal         string
	literalPrefix   string
	trailingPrefix  string
	segmentPatterns []string
	pattern         *regexp.Regexp
	query           []queryConstraint
	// closedQuery is set for a rule with query_keys, and allowedKeys then
	// holds every parameter name the request may carry.
	closedQuery bool
	allowedKeys map[string]struct{}
	body        []bodyConstraint
	// Action is returned when this rule matches.
	Action Action
	// Reason is attached to the decision metadata when this rule matches.
	Reason string
	// Index is the original position of the source rule in the configured rule list.
	Index int
	// Hold is true for a rule configured as action: hold. Action is
	// ActionDeny for those, so matching is deny-like: a constrained hold rule
	// matches when its query or body cannot be evaluated, exactly as a deny
	// rule does, and nothing can dodge it with an unreadable request.
	Hold bool
	// OverLimit is the rule's over_limit block, or nil.
	OverLimit *OverLimit
}

// ProjectHoldToAllow returns rules with every hold rule read as an allow rule.
// The startup exposure analyses (body-blind writes, read exfiltration, BuildKit
// tunnels) use it: whatever an operator can approve must already be something
// the operator was allowed to configure as allow. The input is not modified;
// rules without a hold are shared, not copied.
func ProjectHoldToAllow(rules []*CompiledRule) []*CompiledRule {
	projected := make([]*CompiledRule, len(rules))
	for i, rule := range rules {
		if rule == nil || !rule.Hold {
			projected[i] = rule
			continue
		}
		clone := *rule
		clone.Action = ActionAllow
		clone.Hold = false
		projected[i] = &clone
	}
	return projected
}

// HoldScopeHolds reports whether a hold rule's query and body constraints
// still pass when read as an allow rule would read them. A hold rule matches
// like a deny rule so a request cannot dodge it with something unreadable, but
// an approval has to be scoped by what the operator can actually see: the body
// must have been readable, the constrained query keys must appear once each,
// and every occurrence must satisfy the rule. rawQuery and body are the
// request as it arrived. A rule that is not a hold never holds.
func (cr *CompiledRule) HoldScopeHolds(rawQuery string, body []byte) bool {
	if cr == nil || !cr.Hold {
		return false
	}
	allowSide := *cr
	allowSide.Action = ActionAllow
	if len(cr.query) > 0 {
		q := &requestQuery{raw: rawQuery}
		q.parse()
		if q.err != nil {
			return false
		}
		for _, c := range cr.query {
			if c.occurrences(q.values) > 1 {
				return false
			}
		}
		if !allowSide.matchesQuery(q) {
			return false
		}
	}
	if len(cr.body) > 0 {
		b := requestBodyFromBytes(body)
		if !allowSide.matchesBody(&b) {
			return false
		}
	}
	return true
}

// NormalizePath canonicalizes a request path into the form policy rules are
// matched against. It is a thin wrapper over apipath.NormalizePath, which
// owns the definition and documents why the path is never percent-decoded a
// second time; the name stays here because most of this package and five
// others outside it already call it.
func NormalizePath(p string) string {
	return apipath.NormalizePath(p)
}

// HasVersionPrefix reports whether p begins with a daemon API version prefix
// (e.g. "/v1.45/") that NormalizePath strips before rule matching. A rule
// pattern carrying such a prefix can never match real traffic — the request
// path is normalized first — so it is almost always an authoring mistake worth
// flagging. Thin wrapper over apipath.HasVersionPrefix.
func HasVersionPrefix(p string) bool {
	return apipath.HasVersionPrefix(p)
}

// CompileRule compiles a Rule into a CompiledRule for efficient matching.
func CompileRule(r Rule) (*CompiledRule, error) {
	if r.Hold && r.Action != ActionDeny {
		return nil, errors.New("a hold rule must carry the deny action")
	}
	if r.OverLimit != nil && !r.Hold && r.Action != ActionAllow {
		return nil, errors.New("over_limit is only supported on an allow or hold rule")
	}
	var methodMask httpMethodMask
	var unknownMethods []string
	matchAllMethods := false
	for _, m := range r.Methods {
		if m == "*" {
			matchAllMethods = true
			methodMask = 0
			unknownMethods = nil
			break
		}

		upperMethod := upperHTTPMethodASCII(m)
		if bit := httpMethodBit(upperMethod); bit != 0 {
			methodMask |= bit
			continue
		}
		if !slices.Contains(unknownMethods, upperMethod) {
			unknownMethods = append(unknownMethods, upperMethod)
		}
	}

	query, err := compileQueryConstraints(r.Query)
	if err != nil {
		return nil, err
	}
	closedQuery := r.QueryKeys != nil
	var allowedKeys map[string]struct{}
	if closedQuery {
		if r.Action != ActionAllow {
			return nil, errors.New("query_keys is only supported on an allow rule; put it on the allow rule")
		}
		if err := ValidateQueryKeys(r.QueryKeys, r.Query); err != nil {
			return nil, err
		}
		allowedKeys = compileAllowedKeys(r.QueryKeys, r.Query)
	}
	body, err := compileBodyConstraints(r.Body)
	if err != nil {
		return nil, err
	}

	cr := &CompiledRule{
		query:           query,
		closedQuery:     closedQuery,
		allowedKeys:     allowedKeys,
		body:            body,
		methodMask:      methodMask,
		unknownMethods:  unknownMethods,
		matchAllMethods: matchAllMethods,
		literalPrefix:   literalPrefixForPattern(r.Pattern),
		Action:          r.Action,
		Reason:          r.Reason,
		Index:           r.Index,
		Hold:            r.Hold,
		OverLimit:       r.OverLimit,
	}

	// The four fast paths compare bytes; the regex compares runes. Those agree
	// on every pattern whose text survives UTF-8 decoding unchanged, and only
	// on those. A pattern carrying a rune regexp reads as U+FFFD does not: the
	// anchored regex matches a real U+FFFD and any malformed byte alike, so a
	// path pathMatcherLiteral, matchTrailingDoubleStar or matchGlobSegment
	// would reject is one the dialect says the rule covers. The regex is the
	// definition and the walkers are the optimization, so a pattern that can
	// tell them apart forfeits the optimization.
	if firstReplacementRuneIndex(r.Pattern) < 0 {
		if !strings.Contains(r.Pattern, "*") {
			cr.matcherKind = pathMatcherLiteral
			cr.literal = r.Pattern
			return cr, nil
		}
		if r.Pattern == "/**" {
			cr.matcherKind = pathMatcherMatchAll
			return cr, nil
		}
		if isTrailingDoubleStarPattern(r.Pattern) {
			cr.matcherKind = pathMatcherTrailingDeep
			cr.trailingPrefix = strings.TrimSuffix(r.Pattern, "/**")
			return cr, nil
		}
		if !strings.Contains(r.Pattern, "**") {
			cr.matcherKind = pathMatcherSegmentGlob
			cr.segmentPatterns = splitGlobSegments(r.Pattern)
			return cr, nil
		}
	}

	// Convert glob pattern to regex.
	regexPattern := globToRegex(r.Pattern)
	compiled, err := regexpCompileHook("^" + regexPattern + "$")
	if err != nil {
		return nil, err
	}
	cr.matcherKind = pathMatcherRegex
	cr.pattern = compiled

	return cr, nil
}

func (cr *CompiledRule) matchesNormalizedUpperWithBit(upperMethod string, methodBit httpMethodMask, normalizedPath string) bool {
	// Check method
	if !cr.matchAllMethods {
		if methodBit != 0 {
			if cr.methodMask&methodBit == 0 {
				return false
			}
		} else if !slices.Contains(cr.unknownMethods, upperMethod) {
			return false
		}
	}

	switch cr.matcherKind {
	case pathMatcherLiteral:
		return normalizedPath == cr.literal
	case pathMatcherMatchAll:
		return isRootedOrEmptyPath(normalizedPath)
	case pathMatcherTrailingDeep:
		return matchTrailingDoubleStar(cr.trailingPrefix, normalizedPath)
	case pathMatcherSegmentGlob:
		if cr.literalPrefix != "" && !strings.HasPrefix(normalizedPath, cr.literalPrefix) {
			return false
		}
		return matchGlobSegments(cr.segmentPatterns, normalizedPath)
	case pathMatcherRegex:
		if cr.literalPrefix != "" && !strings.HasPrefix(normalizedPath, cr.literalPrefix) {
			return false
		}
		return cr.pattern.MatchString(normalizedPath)
	default:
		return false
	}
}

// Evaluate evaluates a request against an ordered list of compiled rules.
// Returns the action and the matched rule index. If no rule matches, returns deny.
func Evaluate(rules []*CompiledRule, r *http.Request) (Action, int, string) {
	action, index, reason, _ := EvaluateWithBodyState(rules, r)
	return action, index, reason
}

// BodyState is the body witness the rule walk used for a request: whether a
// body was read at all and whether it parsed into readable fields. Reporting
// callers need it to tell a rule that matched its constraints from one that
// matched fail-closed over an unread body, and they must not reach for a
// second read to find out: the evaluation's own witness is the one that
// decided the request.
type BodyState struct {
	unread bool
}

// Readable reports whether the evaluation read the body and found it a JSON
// object whose keys the engines agree on.
func (b BodyState) Readable() bool { return !b.unread }

// EvaluateWithBodyState is Evaluate plus the body state the rule walk used.
func EvaluateWithBodyState(rules []*CompiledRule, r *http.Request) (Action, int, string, BodyState) {
	routePath, encodedScp := normalizedLibpodImageScpRoutePath(r)
	normalizedPath := NormalizePath(r.URL.Path)
	q := &requestQuery{raw: r.URL.RawQuery}
	b := requestBodyFor(rules, r, normalizedPath, routePath, encodedScp)
	action, index, reason, _ := evaluateRequestPolicyQuery(rules, r, q, b, normalizedPath, routePath, encodedScp)
	return action, index, reason, BodyState{unread: b.unread}
}

// evaluateRequestPolicy evaluates the decoded canonical path used by policy
// rules and, for an encoded libpod image-SCP route, the EscapedPath view used
// by Podman's gorilla/mux router. Both views must allow the request. This keeps
// an encoded action suffix from borrowing an earlier push/tag/untag allow while
// also preventing an encoded alias from bypassing a canonical decoded deny.
// The rejecting view owns denial metadata; when both allow, the encoded route
// view owns metadata and the path handed to request inspectors.
//
// routePath and encodedScp come from the caller's single
// normalizedLibpodImageScpRoutePath classification of the request.
func evaluateRequestPolicy(rules []*CompiledRule, r *http.Request, normalizedPath, routePath string, encodedScp bool) (Action, int, string, string) {
	return evaluateRequestPolicyQuery(rules, r, &requestQuery{raw: r.URL.RawQuery}, requestBodyFor(rules, r, normalizedPath, routePath, encodedScp), normalizedPath, routePath, encodedScp)
}

// emptyRequestBody is the state a request that needs no body read is evaluated
// against. No rule with body constraints can have matched such a request, so
// nothing reads through it, and the middleware's allocation baseline depends on
// it not being allocated per request.
var emptyRequestBody = &requestBody{}

// requestBodyFor reads the request body for `match.body` constraints, and only
// when some body-constrained rule's method and path already match. A policy
// without body constraints, and a request no body constraint can act on, read
// nothing.
func requestBodyFor(rules []*CompiledRule, r *http.Request, normalizedPath, routePath string, encodedScp bool) *requestBody {
	if r == nil || !rulesNeedRequestBody(rules, r.Method, normalizedPath, routePath, encodedScp) {
		return emptyRequestBody
	}
	state := newRequestBody(r)
	return &state
}

// evaluateRequestPolicyQuery is evaluateRequestPolicy with the request's query
// and body state shared across both path views, so each parses at most once.
func evaluateRequestPolicyQuery(rules []*CompiledRule, r *http.Request, q *requestQuery, b *requestBody, normalizedPath, routePath string, encodedScp bool) (Action, int, string, string) {
	if !encodedScp {
		action, index, reason := evaluateNormalizedQuery(rules, r.Method, normalizedPath, q, b)
		return action, index, reason, normalizedPath
	}

	decodedPath := NormalizePath(r.URL.Path)
	decodedRule := evaluateNormalizedQueryRule(rules, r.Method, decodedPath, q, b)
	if decodedRule != nil && decodedRule.Hold {
		// A hold waives only the verdict of its own rule. The route view is
		// the other half of the same request, so it has to reach the same
		// rule, or an approval of one view would waive a separate deny on the
		// other. Views that disagree are not holdable: they deny.
		if routeRule := evaluateNormalizedQueryRule(rules, r.Method, routePath, q, b); routeRule != decodedRule {
			return ActionDeny, -1, ReasonDivergentPathViews, routePath
		}
		return decodedRule.Action, decodedRule.Index, decodedRule.Reason, routePath
	}
	action, index, reason := ruleVerdict(decodedRule)
	if action != ActionAllow {
		return action, index, reason, decodedPath
	}

	routeRule := evaluateNormalizedQueryRule(rules, r.Method, routePath, q, b)
	if routeRule != nil && routeRule.Hold {
		// Allowed on one view and held on the other: not holdable either.
		return ActionDeny, -1, ReasonDivergentPathViews, routePath
	}
	action, index, reason = ruleVerdict(routeRule)
	return action, index, reason, routePath
}

func normalizedLibpodImageScpRoutePath(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil || r.Method != http.MethodPost {
		return "", false
	}
	decodedPath := NormalizePath(r.URL.Path)
	routePath := NormalizePodmanRoutePath(r.URL.EscapedPath())
	if routePath == decodedPath || !isLibpodImageScpRoutePath(routePath) {
		return "", false
	}
	return routePath, true
}

// NormalizePodmanRoutePath keeps the trailing slash that gorilla/mux includes
// in route matching while applying the same API-version and clean-path rules
// used for policy paths. It is a thin wrapper over
// apipath.NormalizePodmanRoutePath, which owns the definition and documents
// why that trailing slash is security-significant on Podman's anchored
// push/tag/untag routes; the name stays here because the rule evaluator and
// the ownership middleware both already call it.
//
// This is the only path shape rule matching ever sees with a trailing slash,
// and every matcher kind treats that slash as a real, empty final segment.
// See matchGlobSegments for why the segment walker has to agree with the
// regex there rather than absorb the slash.
func NormalizePodmanRoutePath(p string) string {
	return apipath.NormalizePodmanRoutePath(p)
}

// isLibpodImageScpRoutePath reports whether Podman's router dispatches
// routePath to the image-SCP handler. The route is
// POST /libpod/images/scp/{name:.*} and `.*` matches the empty string, so the
// bare /libpod/images/scp/ is an SCP call with an empty source name, not a
// non-route: verified against Podman v5.8.1's registration order
// (pkg/api/server/register_images.go, /libpod/images/{name:.*}/push at line
// 817 through /libpod/images/scp/{name:.*} at line 2236) replayed through
// gorilla/mux v1.8.1, where POST /v5.0.0/libpod/images/scp/ dispatches to
// ImageScp with name="". An empty name is refused deeper in, by
// ExecuteTransfer's "no source image specified", but that is the handler's
// argument validation and not a routing boundary, so treating the bare route
// as reachable is what keeps the route view and the decoded path from
// disagreeing about which handler a request reaches.
//
// The action suffixes stay excluded: /libpod/images/{name:.*}/push, /tag and
// /untag are registered earlier, so .../scp/app/push is a push of the image
// "scp/app". A trailing slash defeats those anchored routes, which is why
// .../scp/app/push/ falls through to this catch-all.
func isLibpodImageScpRoutePath(routePath string) bool {
	rest, ok := strings.CutPrefix(routePath, libpodPathPrefix+"images/scp/")
	if !ok {
		return false
	}
	for _, action := range []string{"push", "tag", "untag"} {
		if rest == action || strings.HasSuffix(rest, "/"+action) {
			return false
		}
	}
	return true
}

func evaluateNormalized(rules []*CompiledRule, method, normalizedPath string) (Action, int, string) {
	return evaluateNormalizedQuery(rules, method, normalizedPath, &requestQuery{}, &requestBody{})
}

func evaluateNormalizedQuery(rules []*CompiledRule, method, normalizedPath string, q *requestQuery, b *requestBody) (Action, int, string) {
	return ruleVerdict(evaluateNormalizedQueryRule(rules, method, normalizedPath, q, b))
}

// evaluateNormalizedQueryRule is the first rule that matches, or nil when none
// does and the default deny applies.
func evaluateNormalizedQueryRule(rules []*CompiledRule, method, normalizedPath string, q *requestQuery, b *requestBody) *CompiledRule {
	upperMethod := upperHTTPMethodASCII(method)
	methodBit := httpMethodBit(upperMethod)
	for _, rule := range rules {
		if rule.matchesNormalizedUpperWithBit(upperMethod, methodBit, normalizedPath) && rule.matchesQuery(q) && rule.matchesBody(b) {
			return rule
		}
	}
	return nil
}

// ruleVerdict is the decision a matched rule carries, or the default deny for
// no match.
func ruleVerdict(rule *CompiledRule) (Action, int, string) {
	if rule == nil {
		return ActionDeny, -1, ReasonNoMatchingAllowRule
	}
	return rule.Action, rule.Index, rule.Reason
}

func httpMethodBit(method string) httpMethodMask {
	switch method {
	case http.MethodGet:
		return httpMethodMaskGet
	case http.MethodHead:
		return httpMethodMaskHead
	case http.MethodPost:
		return httpMethodMaskPost
	case http.MethodPut:
		return httpMethodMaskPut
	case http.MethodDelete:
		return httpMethodMaskDelete
	case http.MethodPatch:
		return httpMethodMaskPatch
	case http.MethodOptions:
		return httpMethodMaskOptions
	case http.MethodConnect:
		return httpMethodMaskConnect
	case http.MethodTrace:
		return httpMethodMaskTrace
	default:
		return 0
	}
}

func upperHTTPMethodASCII(method string) string {
	firstLower := -1
	for i := 0; i < len(method); i++ {
		c := method[i]
		switch {
		case c >= utf8.RuneSelf:
			return strings.ToUpper(method)
		case 'a' <= c && c <= 'z':
			if firstLower == -1 {
				firstLower = i
			}
		}
	}

	if firstLower == -1 {
		return method
	}

	buf := make([]byte, len(method))
	copy(buf, method)
	for i := firstLower; i < len(buf); i++ {
		if 'a' <= buf[i] && buf[i] <= 'z' {
			buf[i] -= 'a' - 'A'
		}
	}
	return string(buf)
}

func isTrailingDoubleStarPattern(pattern string) bool {
	return strings.HasSuffix(pattern, "/**") && !strings.Contains(pattern[:len(pattern)-3], "*")
}

// splitGlobSegments splits a single-star pattern on "/" without trimming
// anything. A leading "/" therefore becomes a leading empty segment, exactly
// as it does when the same pattern is split by the anchored regex: the "/" is
// a separator the path has to carry too, not decoration to be normalized away.
// Trimming it here (and the matching trim matchGlobSegments used to apply to
// the path) canceled out for a rooted pattern but erased the distinction for
// a rootless one, so "containers/*" compiled to the same segments as
// "/containers/*" and matched "/containers/json" while its own regex,
// "^containers/[^/]*$", did not.
func splitGlobSegments(pattern string) []string {
	return strings.Split(pattern, "/")
}

// isRootedOrEmptyPath reports exactly what the anchored regex "/**" compiles
// to — "^(/(?s:.*))?$" — accepts: the empty string, or a path beginning with
// "/". It is the guard on the match-all fast path, which used to answer an
// unconditional true and was therefore the one matcher kind wider than the
// pattern standing behind it.
//
// The gap is only reachable with an unrooted request target. Go's server
// parses a non-OPTIONS asterisk-form request line ("GET * HTTP/1.1") into
// r.URL.Path == "*" and hands it to the handler — only "OPTIONS *" is
// answered by the server itself — and an absolute-form line with no path
// ("GET http://host HTTP/1.1"), an opaque target ("GET foo:bar") or a CONNECT
// authority-form line all arrive with r.URL.Path == "". NormalizePath
// preserves both shapes, so they reached Evaluate unrooted, where a catch-all
// "/**" allow rule admitted them and its own regex would not. Every other
// matcher kind already refused: a literal cannot equal them, the segment
// walker cannot spend a rooted pattern's leading empty segment against them,
// matchTrailingDoubleStar needs the prefix, and the regex kinds are anchored.
//
// withRequestTargetGuard now rejects an unrooted target at the edge with 400
// before any layer evaluates it, so this bound is defense in depth: it keeps
// the fast path equal to its own regex for every caller of Evaluate, not only
// the ones sitting behind that guard.
func isRootedOrEmptyPath(p string) bool {
	return p == "" || p[0] == '/'
}

func matchTrailingDoubleStar(prefix, path string) bool {
	if prefix == "" {
		return true
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// matchGlobSegments matches a single-star glob (a pattern with "*" but no
// "**") against a normalized path by walking both a segment at a time. It is
// the allocation-free stand-in for the anchored regex the same pattern
// compiles to, so its verdict has to be identical to
// "^" + glob.ToRegexString(pattern) + "$": the path must carry exactly as many
// "/"-separated segments as the pattern, because the "[^/]*" a "*" compiles to
// can never cross a separator.
//
// That makes a trailing slash a real, empty final segment rather than
// punctuation. "/containers/*" does not match "/containers/abc/", which is two
// segments after "containers", and "/*/*/*" does match "/a/b/", whose third
// segment is empty. NormalizePath's path.Clean strips a trailing slash, so the
// distinction is invisible on the ordinary policy path; the one view that
// keeps it is NormalizePodmanRoutePath, which mirrors what gorilla/mux routes
// on for Podman's image-SCP endpoint. There the empty segment is part of the
// image name Podman would act on, so a rule spelling one segment must not
// quietly cover two, and a deny spelling two must not be dodged by a path
// whose second segment is empty.
//
// A leading "/" is a separator on both sides for the same reason. The walker
// used to strip one from the path here and one from the pattern in
// splitGlobSegments, which canceled for a rooted pattern but made a rootless
// one match as if it were rooted: "*" matched "/_ping" where "^[^/]*$" does
// not. Neither strip happens now, so a rooted path's leading empty segment has
// to be spent by a leading empty pattern segment. A rootless pattern only
// matches a rooted path when its own leading segment is a bare "*" that can
// absorb that empty segment — "*" and "*/json" do, "containers/*" does not,
// because "containers" cannot match the empty string. That is exactly why
// rejecting a rootless pattern at the entry points (config validation for
// match.path, clientacl.compileContainerLabelRules for a container-label
// grant) is the real enforcement here, not any property of this matcher.
func matchGlobSegments(patternSegments []string, path string) bool {
	last := len(patternSegments) - 1
	if last < 0 {
		return false
	}

	for _, patternSegment := range patternSegments[:last] {
		segment, rest, hasMore := strings.Cut(path, "/")
		if !hasMore || !matchGlobSegment(patternSegment, segment) {
			return false
		}
		path = rest
	}

	// The final pattern segment has to consume the whole remainder. A "/" left
	// in it means the path carries more segments than the pattern spends.
	return !strings.Contains(path, "/") && matchGlobSegment(patternSegments[last], path)
}

func matchGlobSegment(pattern, segment string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return pattern == segment
	}

	segmentIndex := 0
	patternIndex := 0
	starIndex := -1
	segmentRetry := 0
	for segmentIndex < len(segment) {
		// A pattern star is always the wildcard, never a literal: the regex this
		// walker stands in for compiles it to [^/]*, so a path segment carrying
		// a literal '*' must not be allowed to consume it byte-for-byte. Testing
		// equality first did exactly that and left no star to backtrack to, so
		// "web-*" failed to match "web-*1" while the regex matched it.
		if patternIndex < len(pattern) && pattern[patternIndex] == '*' {
			starIndex = patternIndex
			patternIndex++
			segmentRetry = segmentIndex
			continue
		}
		if patternIndex < len(pattern) && pattern[patternIndex] == segment[segmentIndex] {
			patternIndex++
			segmentIndex++
			continue
		}
		if starIndex == -1 {
			return false
		}
		patternIndex = starIndex + 1
		segmentRetry++
		segmentIndex = segmentRetry
	}

	for patternIndex < len(pattern) && pattern[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(pattern)
}

// literalPrefixForPattern derives the literal head every path a pattern
// matches has to carry. It is the allocation-free fast reject in front of the
// regex and segment matchers, so it has to be a prefix of every string the
// pattern's own anchored regex accepts. One byte too long and the
// optimization has become a policy change, and on a deny rule it is the
// dangerous direction: the path the gate turns away falls through to whatever
// allow sits below it.
//
// Everything before the first "*" is literal except one case. A "*" that
// opens a "/**" takes the slash before it into an optional group, so that
// slash belongs in the prefix only when the text after the group still
// guarantees one. "/containers/**/json" guarantees it, because "/containers"
// followed by the collapsed group still has "/json" to come. "/containers/**"
// does not, and neither does "/containers/**/**": every "/**" is optional, so
// both match the bare "/containers".
//
// The scan also stops at the first rune regexp reads as U+FFFD, because the
// gate compares bytes and from there on the two no longer describe the same
// text. glob.ToRegexString decodes the pattern before quoting it, so a
// malformed byte and a literal U+FFFD both compile to the same rune, and that
// rune matches either spelling in the path. Keeping those bytes in the prefix
// is the one-byte-too-long case again: "/con\xfftainers/*" would demand its own
// spelling and turn away "/con\uFFFDtainers/json", which its regex accepts.
func literalPrefixForPattern(pattern string) string {
	limit := len(pattern)
	if i := firstReplacementRuneIndex(pattern); i >= 0 {
		limit = i
	}
	for i := 0; i < limit; i++ {
		if pattern[i] != '*' {
			continue
		}

		prefix := pattern[:i]
		if i > 0 && pattern[i-1] == '/' && i+1 < len(pattern) && pattern[i+1] == '*' &&
			!glob.EveryMatchStartsWithSlash(pattern[i+2:]) {
			return strings.TrimSuffix(prefix, "/")
		}
		return prefix
	}
	return pattern[:limit]
}

// firstReplacementRuneIndex returns the byte offset of the first rune in s
// that Go's regexp reads as U+FFFD, or -1 when there is none. Both spellings
// count and they have to: regexp decodes the subject as UTF-8, stepping every
// byte that is not part of a well-formed sequence as U+FFFD with width one, so
// a pattern carrying that rune matches text it is not byte-for-byte equal to,
// and a pattern carrying a malformed byte matches text that is not equal to
// it either. utf8.ValidString would catch only the second. Ranging a string
// yields utf8.RuneError for both, which is exactly the set this has to find.
func firstReplacementRuneIndex(s string) int {
	for i, r := range s {
		if r == utf8.RuneError {
			return i
		}
	}
	return -1
}

// GlobToRegexString converts the sockguard glob dialect to a regex string.
// Kept as a thin re-export of glob.ToRegexString for callers that already
// depend on the filter package.
func GlobToRegexString(pattern string) string {
	return glob.ToRegexString(pattern)
}

func globToRegex(pattern string) string {
	return glob.ToRegexString(pattern)
}
