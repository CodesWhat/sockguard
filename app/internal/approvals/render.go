package approvals

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/logopt"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// Rendering bounds (design note, section 10). A request that does not fit is
// refused, never truncated: an operator must either see all of what they
// approve or be told it can't be shown.
const (
	// MaxRenderLeaves is the most JSON leaves, zero-valued ones included, and
	// the most query pairs, a rendering lists.
	MaxRenderLeaves = 256
	// MaxRenderPathBytes bounds one rendered leaf path.
	MaxRenderPathBytes = 256
	// MaxRenderValueBytes bounds one rendered value, envelope field or
	// query value.
	MaxRenderValueBytes = 512
	// MaxRenderBytes bounds the whole rendering.
	MaxRenderBytes = 32 << 10

	maxRenderDepth     = 32
	maxRenderBodyBytes = 1 << 20

	// leavesMarker starts the leaf listing. Every line before it is the
	// summary tier. No leaf line can be mistaken for it: leaves are indented
	// and every value is escaped, so a request cannot forge a line that
	// begins with the marker.
	leavesMarker = "--- leaves ---"

	redactedValue = "<hidden>"
)

// ErrNotRenderable is returned, wrapped in a *RenderError, for a request the
// operator could not be shown in full. The request is denied, not held.
var ErrNotRenderable = errors.New("approvals: request is not renderable")

// RenderError names why a request could not be rendered. Reason is a short
// stable code and Detail a human sentence that never carries request bytes.
type RenderError struct {
	Reason string
	Detail string
}

func (e *RenderError) Error() string {
	return "approvals: request is not renderable: " + e.Reason + ": " + e.Detail
}

// Unwrap lets errors.Is(err, ErrNotRenderable) match.
func (e *RenderError) Unwrap() error { return ErrNotRenderable }

func notRenderable(reason, format string, args ...any) error {
	return &RenderError{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Reasons a *RenderError carries.
const (
	ReasonBodyTooLarge  = "body_too_large"
	ReasonInvalidJSON   = "invalid_json"
	ReasonInvalidUTF8   = "invalid_utf8"
	ReasonDuplicateKey  = "duplicate_key"
	ReasonTooDeep       = "too_deep"
	ReasonTooManyLeaves = "too_many_leaves"
	ReasonPathTooLong   = "path_too_long"
	ReasonValueTooLong  = "value_too_long"
	ReasonInvalidQuery  = "invalid_query"
	ReasonTooLarge      = "too_large"
	// ReasonUnshowableAddress is a log destination the operator can't be
	// shown without also being shown a credential.
	ReasonUnshowableAddress = "unshowable_address"
)

// RenderInput is what the operator is shown for one ask. It carries no id or
// timestamps: those exist only once the registry stores the ask, and the
// rendering is hashed before that.
type RenderInput struct {
	Profile   string
	Listener  string
	Upstream  string
	Principal string
	// Source is the client address as the proxy saw it.
	Source string
	// Rule is the 1-based number of the matched rule and Reason its
	// configured reason, if any.
	Rule   int
	Reason string
	// OverLimit is set for a request the profile's limits refused and the
	// rule's over_limit block passed.
	OverLimit *OverLimit
	Method    string
	// Path is the normalized path the rules matched. RawPath is the path as
	// received and is shown only when it differs.
	Path    string
	RawPath string
	// RawQuery is the raw query string.
	RawQuery string
	// Header is the request header. Only the names of unusual headers are
	// shown, never a value.
	Header http.Header
	// Body is the full request body. It is empty or JSON.
	Body []byte
	// Gates names the downstream gates that still apply after an approval,
	// such as "ownership" or "request_body".
	Gates []string
	// ExecContainerID is the immutable container ID the exec inspector pinned
	// for an exec create. The path carries the name as the client spelled it,
	// and a name can be re-pointed between the ask and the retry, so the
	// operator is shown the ID the approval is bound to.
	ExecContainerID string
}

// OverLimit is what the operator is told about a request past a limit.
type OverLimit struct {
	// Refusal is the reason the normal limits refused the request.
	Refusal string
	// Limits is every limit the request is past.
	Limits []Limit
}

// Limit is one over_limit key the request is past.
type Limit struct {
	Key string
	// Entries are what the request asks a list key for that the normal list
	// lacks.
	Entries []string
	// Requested is what the request asks of a numeric key, Normal the
	// profile's ceiling and Allowed the rule's.
	Requested, Normal, Allowed int64
	// DefaultSwap is set for a memory and swap total the request doesn't
	// name, which the daemon takes to be twice the memory limit.
	DefaultSwap bool
}

// Flag is one typed highlight. It is a reading aid: the leaf listing is the
// source of truth. Detail is escaped, ASCII-only text.
type Flag struct {
	Code   string
	Detail string
}

// Rendering is the operator's view of a request.
type Rendering struct {
	// Text is the full rendering, which is what the registry stores and
	// hashes. It is ASCII-only.
	Text []byte
	// Flags are the risk flags found in the request.
	Flags []Flag
	// Leaves counts every JSON leaf listed and ZeroLeaves how many of those
	// are zero-valued. Zero-valued leaves are listed, not skipped: an explicit
	// zero can mean something other than an absent field.
	Leaves     int
	ZeroLeaves int
}

// Digest is the SHA-256 of Text in hex, the value an approver echoes back as
// seen. It matches Entry.RenderSHA256 for the same bytes.
func (r Rendering) Digest() string { return RenderDigest(r.Text) }

// RenderDigest returns the hex SHA-256 of a rendering.
func RenderDigest(text []byte) string {
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

// Summary returns the lower disclosure tier of a stored rendering: the
// envelope, flags and counts, with no leaf values. It returns nil for text
// that does not carry the leaf marker, so a malformed input discloses nothing.
func Summary(text []byte) []byte {
	i := bytes.Index(text, []byte("\n"+leavesMarker+"\n"))
	if i < 0 {
		return nil
	}
	return append([]byte(nil), text[:i+1]...)
}

// standardHeaders are the header names every client sends. They are left out
// of the header listing, which exists to surface the unusual ones.
var standardHeaders = map[string]struct{}{
	"Accept": {}, "Content-Type": {}, "Host": {}, "User-Agent": {},
	"Content-Length": {}, "Accept-Encoding": {}, "Connection": {},
}

// Render builds the operator's view of a request, or refuses with a
// *RenderError. Every refusal denies the request.
func Render(in RenderInput) (Rendering, error) {
	var out Rendering

	// The raw query is split before anything is quoted, so bound it first.
	if len(in.RawQuery) > MaxRenderBytes {
		return out, notRenderable(ReasonValueTooLong, "the query is %d bytes, over the %d byte limit", len(in.RawQuery), MaxRenderBytes)
	}
	tree, leaves, zero, err := readBody(in.Body)
	if err != nil {
		return out, err
	}
	pairs, err := queryPairs(in.RawQuery)
	if err != nil {
		return out, err
	}

	var b strings.Builder
	b.WriteString("sockguard approval request\n")
	for _, f := range []struct{ name, value string }{
		{"profile", in.Profile},
		{"listener", in.Listener},
		{"upstream", in.Upstream},
		{"principal", in.Principal},
		{"source", in.Source},
	} {
		q, err := quoteBounded(f.name, f.value, MaxRenderValueBytes)
		if err != nil {
			return out, err
		}
		b.WriteString(f.name + ": " + q + "\n")
	}
	reason, err := quoteBounded("reason", in.Reason, MaxRenderValueBytes)
	if err != nil {
		return out, err
	}
	b.WriteString("rule: " + strconv.Itoa(in.Rule) + " reason: " + reason + "\n")
	if in.OverLimit != nil {
		if err := writeOverLimit(&b, in.OverLimit); err != nil {
			return out, err
		}
	}

	method, err := quoteBounded("method", in.Method, MaxRenderValueBytes)
	if err != nil {
		return out, err
	}
	path, err := quoteBounded("path", in.Path, MaxRenderValueBytes)
	if err != nil {
		return out, err
	}
	b.WriteString("method: " + method + "\npath: " + path + "\n")
	if in.ExecContainerID != "" {
		id, err := quoteBounded("exec container id", in.ExecContainerID, MaxRenderValueBytes)
		if err != nil {
			return out, err
		}
		b.WriteString("exec container (pinned id): " + id + "\n")
	}
	if in.RawPath != "" && in.RawPath != in.Path {
		raw, err := quoteBounded("raw_path", in.RawPath, MaxRenderValueBytes)
		if err != nil {
			return out, err
		}
		b.WriteString("raw_path: " + raw + "\n")
	}

	if len(pairs) == 0 {
		b.WriteString("query: none\n")
	} else {
		b.WriteString("query:\n")
		for _, p := range pairs {
			k, err := quoteBounded("query key", p[0], MaxRenderPathBytes)
			if err != nil {
				return out, err
			}
			v, err := quoteBounded("query value", p[1], MaxRenderValueBytes)
			if err != nil {
				return out, err
			}
			// The original value is bounded first, so hiding it never lets
			// an oversized one through.
			shown := queryValue(in.Path, p[0], p[1])
			if takesLogOptionsQuery(in.Method, in.Path) && strings.EqualFold(p[0], "logOptions") {
				if shown, err = queryLogOption(p[1]); err != nil {
					return out, err
				}
			}
			if shown != p[1] {
				v = strconv.QuoteToASCII(shown)
			}
			b.WriteString("  " + k + " = " + v + "\n")
		}
	}

	names, err := headerNames(in.Header)
	if err != nil {
		return out, err
	}
	if len(names) == 0 {
		b.WriteString("headers: none beyond the standard ones\n")
	} else {
		b.WriteString("headers beyond the standard ones (names only, values are not shown):\n")
		for _, n := range names {
			b.WriteString("  " + n + "\n")
		}
	}

	if len(in.Gates) == 0 {
		b.WriteString("gates after approval: none configured\n")
	} else {
		quoted := make([]string, len(in.Gates))
		for i, g := range in.Gates {
			if quoted[i], err = quoteBounded("gate", g, MaxRenderValueBytes); err != nil {
				return out, err
			}
		}
		b.WriteString("gates after approval: " + strings.Join(quoted, ", ") + "\n")
	}
	if slices.Contains(in.Gates, "ownership") {
		b.WriteString("warning: ownership runs after approval and adds owner labels and may rewrite names, so what Docker receives differs from this view in exactly those ways\n")
	}

	if len(in.Body) == 0 {
		b.WriteString("body: none\n")
	} else {
		b.WriteString("body: json, " + strconv.Itoa(len(in.Body)) + " bytes\n")
	}

	flags := riskFlags(in.Method, in.Path, tree)
	if in.OverLimit != nil {
		flags = append(flags, Flag{Code: FlagOverLimit, Detail: "past the normal limits of this client"})
	}
	if len(flags) == 0 {
		b.WriteString("flags: none\n")
	} else {
		b.WriteString("flags:\n")
		for _, f := range flags {
			b.WriteString("  - " + f.Code + ": " + f.Detail + "\n")
		}
	}

	b.WriteString("leaves: " + strconv.Itoa(len(leaves)) + " listed, " + strconv.Itoa(zero) + " zero-valued\n")
	b.WriteString(leavesMarker + "\n")
	for _, l := range leaves {
		b.WriteString("  " + l.path + " = " + l.value + "\n")
	}

	if b.Len() > MaxRenderBytes {
		return out, notRenderable(ReasonTooLarge, "the rendering is %d bytes, over the %d byte limit", b.Len(), MaxRenderBytes)
	}
	out.Text = []byte(b.String())
	out.Flags = flags
	out.Leaves = len(leaves)
	out.ZeroLeaves = zero
	return out, nil
}

// writeOverLimit writes the over_limit section of the summary tier.
func writeOverLimit(b *strings.Builder, over *OverLimit) error {
	refusal, err := quoteBounded("refusal reason", over.Refusal, MaxRenderValueBytes)
	if err != nil {
		return err
	}
	b.WriteString("over limit: the normal limits refuse this request\n  refused: " + refusal + "\n")
	b.WriteString("  past the normal limits:\n")
	for _, limit := range over.Limits {
		if len(limit.Entries) == 0 {
			asks := "requests " + strconv.FormatInt(limit.Requested, 10)
			if limit.DefaultSwap {
				asks = "requests no swap value, so memory plus swap is twice the memory limit, " + strconv.FormatInt(limit.Requested, 10)
			}
			b.WriteString("    " + limit.Key + ": " + asks + ", normal limit " + strconv.FormatInt(limit.Normal, 10) +
				", this rule allows " + strconv.FormatInt(limit.Allowed, 10) + "\n")
			continue
		}
		quoted := make([]string, len(limit.Entries))
		for i, entry := range limit.Entries {
			if quoted[i], err = quoteBounded(limit.Key, entry, MaxRenderValueBytes); err != nil {
				return err
			}
		}
		b.WriteString("    " + limit.Key + ": requests " + strings.Join(quoted, ", ") + ", not in the normal list\n")
	}
	return nil
}

// quoteBounded escapes s to ASCII with Go %+q rules, so control characters,
// ANSI sequences, bidirectional overrides and look-alike Unicode come out as
// escapes, and refuses a value over limit bytes.
func quoteBounded(what, s string, limit int) (string, error) {
	// An escaped string is never shorter than its input, so a long input is
	// refused before any work is done on it.
	if len(s) > limit {
		return "", notRenderable(ReasonValueTooLong, "%s is %d bytes, over the %d byte limit", what, len(s), limit)
	}
	q := strconv.QuoteToASCII(s)
	if len(q)-2 > limit {
		return "", notRenderable(ReasonValueTooLong, "%s is %d bytes once escaped, over the %d byte limit", what, len(q), limit)
	}
	return q, nil
}

// queryPairs decodes a raw query into key and value pairs, in order. A query
// that does not decode cleanly is not rendered: the operator would otherwise
// approve a different request than the engine reads.
func queryPairs(raw string) ([][2]string, error) {
	if raw == "" {
		return nil, nil
	}
	// ReverseProxy uses ParseQuery to clean malformed or over-limit queries.
	// Validate with the same parser, then retain the original pair order.
	if _, err := url.ParseQuery(raw); err != nil {
		return nil, notRenderable(ReasonInvalidQuery, "the forwarding parser rejected the query")
	}
	var pairs [][2]string
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		key, _ := url.QueryUnescape(k)
		val, _ := url.QueryUnescape(v)
		pairs = append(pairs, [2]string{key, val})
		if len(pairs) > MaxRenderLeaves {
			return nil, notRenderable(ReasonTooManyLeaves, "the query has more than %d pairs", MaxRenderLeaves)
		}
	}
	return pairs, nil
}

// queryValue returns the text shown for one query pair. dockerode clients
// repeat the whole create body in the query string, where the engine ignores
// it, so environment values are hidden there as they are in the body. A
// TaskTemplate is one JSON value that can hold them, so all of it is hidden,
// and so is one that can hold log options.
func queryValue(path, key, value string) string {
	if !carriesEnvBody(path) {
		return value
	}
	switch {
	case strings.EqualFold(key, "TaskTemplate"), strings.EqualFold(key, "log_configuration"):
		return redactedValue
	case strings.EqualFold(key, "HostConfig"):
		if value != "" && mayHoldLogConfig(value) {
			return redactedValue
		}
	case strings.EqualFold(key, "Env"):
		if t := strings.TrimSpace(value); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			return redactedValue
		}
		if name, _, ok := strings.Cut(value, "="); ok {
			return name + "=" + redactedValue
		}
	}
	return value
}

// mayHoldLogConfig reports whether a HostConfig query value has a LogConfig,
// or can't be read to rule one out.
func mayHoldLogConfig(value string) bool {
	dec := json.NewDecoder(strings.NewReader(value))
	tree, err := parseJSON(dec, 0)
	host, ok := tree.(*jsonObject)
	if err != nil || !ok {
		return true
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return true
	}
	_, found := host.get("LogConfig")
	return found
}

// carriesEnvBody reports whether path takes a body with environment values:
// container create, exec create, commit, and service create and update.
func carriesEnvBody(path string) bool {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	n := len(segs)
	if n >= 2 && segs[n-1] == "create" {
		return segs[n-2] == "containers" || segs[n-2] == "services"
	}
	if segs[n-1] == "commit" {
		return true
	}
	return n >= 3 && (segs[n-3] == "containers" && segs[n-1] == "exec" ||
		segs[n-3] == "services" && segs[n-1] == "update")
}

// headerNames lists the canonical, escaped names of the headers that are
// neither standard nor volatile, sorted and without duplicates.
func headerNames(h http.Header) ([]string, error) {
	seen := make(map[string]struct{}, len(h))
	for name := range h {
		canon := http.CanonicalHeaderKey(name)
		if _, ok := standardHeaders[canon]; ok {
			continue
		}
		if _, ok := volatileHeaders[strings.ToLower(canon)]; ok {
			continue
		}
		seen[canon] = struct{}{}
	}
	if len(seen) > MaxRenderLeaves {
		return nil, notRenderable(ReasonTooManyLeaves, "the request has more than %d unusual headers", MaxRenderLeaves)
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		q, err := quoteBounded("header name", name, MaxRenderPathBytes)
		if err != nil {
			return nil, err
		}
		names = append(names, q)
	}
	sort.Strings(names)
	return names, nil
}

// jsonObject keeps keys in the order the request sent them.
type jsonObject struct {
	keys []string
	vals []any
}

// get finds a key the way the engine's decoder does, ignoring case.
func (o *jsonObject) get(name string) (any, bool) {
	for i, k := range o.keys {
		if strings.EqualFold(k, name) {
			return o.vals[i], true
		}
	}
	return nil, false
}

type leaf struct{ path, value string }

// readBody parses the body into a tree and lists its leaves, zero-valued ones
// included. An empty body has none.
func readBody(body []byte) (tree any, leaves []leaf, zero int, err error) {
	if len(body) == 0 {
		return nil, nil, 0, nil
	}
	if len(body) > maxRenderBodyBytes {
		return nil, nil, 0, notRenderable(ReasonBodyTooLarge, "the body is %d bytes, over the %d byte limit", len(body), maxRenderBodyBytes)
	}

	// encoding/json turns an invalid byte into U+FFFD, so two bodies the engine
	// could read differently would render identically. Refuse before decoding.
	if !utf8.Valid(body) {
		return nil, nil, 0, notRenderable(ReasonInvalidUTF8, "the body is not valid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	tree, err = parseJSON(dec, 0)
	if err != nil {
		return nil, nil, 0, err
	}
	if _, terr := dec.Token(); !errors.Is(terr, io.EOF) {
		return nil, nil, 0, notRenderable(ReasonInvalidJSON, "the body has data after the first JSON value")
	}

	w := leafWalk{}
	if err := w.walk(tree, redactNone); err != nil {
		return nil, nil, 0, err
	}
	return tree, w.leaves, w.zero, nil
}

// parseJSON reads one value. It refuses an object that repeats a key, whether
// byte for byte or under the case folding the engine's decoder applies, so the
// operator's view and the engine's decode cannot differ. This is stricter than
// the body inspectors' check on purpose: no data-map exemption.
func parseJSON(dec *json.Decoder, depth int) (any, error) {
	if depth > maxRenderDepth {
		return nil, notRenderable(ReasonTooDeep, "the body nests more than %d levels", maxRenderDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, notRenderable(ReasonInvalidJSON, "the body is not valid JSON")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}

	if delim == '[' {
		arr := []any{}
		for dec.More() {
			v, err := parseJSON(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, notRenderable(ReasonInvalidJSON, "the body is not valid JSON")
		}
		return arr, nil
	}

	obj := &jsonObject{}
	folded := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, notRenderable(ReasonInvalidJSON, "the body is not valid JSON")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, notRenderable(ReasonInvalidJSON, "the body is not valid JSON")
		}
		fk := foldKey(key)
		if _, dup := folded[fk]; dup {
			return nil, notRenderable(ReasonDuplicateKey, "an object repeats a key, so the engine and this view could read it differently")
		}
		folded[fk] = struct{}{}
		v, err := parseJSON(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj.keys = append(obj.keys, key)
		obj.vals = append(obj.vals, v)
	}
	if _, err := dec.Token(); err != nil {
		return nil, notRenderable(ReasonInvalidJSON, "the body is not valid JSON")
	}
	return obj, nil
}

// foldKey maps a key to the smallest member of each rune's case-folding
// orbit, so two keys have the same result exactly when strings.EqualFold
// holds, without comparing every pair.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// pathSeg is one step of a leaf path. Paths are kept as steps and rendered
// only for a leaf that is listed, so a long key cannot be paid for once per
// zero-valued leaf below it.
type pathSeg struct {
	key   string
	index int
	isIdx bool
}

// redactMode says how the walk redacts the values below an environment field
// or a log driver's options.
type redactMode int

const (
	redactNone redactMode = iota
	// envList is Docker's Env, a list of NAME=value strings: the name stays,
	// the value is hidden.
	envList
	// envMap hides every string value in an environment map.
	envMap
	// logOptions is a log driver's options object: each value is judged by its
	// option name.
	logOptions
	// logAddress is an option naming where logs go. Credentials an address can
	// carry are hidden.
	logAddress
	// logHidden hides every value below it.
	logHidden
)

type leafWalk struct {
	stack  []pathSeg
	leaves []leaf
	zero   int
}

// envModeFor picks the redaction by position and shape. The engine reads
// environment values at four places: the top-level Env of a container create
// or exec create (Docker, a list of NAME=value strings), the top-level env of
// a libpod create (a map of name to value), and Env under
// TaskTemplate.ContainerSpec or TaskTemplate.PluginSpec of a service spec (a
// list). A key called env anywhere else, such as a network named env, is
// ordinary data and is shown. Maps at recognized locations hide string values
// even when a different entry has an invalid type.
func (w *leafWalk) envModeFor(key string, v any) redactMode {
	if !strings.EqualFold(key, "Env") || !w.atEnvParent() {
		return redactNone
	}
	switch v.(type) {
	case []any:
		return envList
	case *jsonObject:
		return envMap
	}
	return redactNone
}

// logModeFor picks the redaction of a log driver's options object, by position
// like envModeFor: HostConfig.LogConfig.Config of a container create,
// TaskTemplate.LogDriver.Options of a service spec, log_configuration.options
// of a libpod create and TaskDefaults.LogDriver.Options of a swarm spec, which
// /swarm/init nests under Spec. Anything there that isn't an object is hidden.
func (w *leafWalk) logModeFor(key string, v any) redactMode {
	var found bool
	switch {
	case strings.EqualFold(key, "Config"):
		found = w.at("HostConfig", "LogConfig")
	case strings.EqualFold(key, "Options"):
		found = w.at("log_configuration") || w.at("TaskTemplate", "LogDriver") ||
			w.at("TaskDefaults", "LogDriver") || w.at("Spec", "TaskDefaults", "LogDriver")
	}
	if !found {
		return redactNone
	}
	if _, ok := v.(*jsonObject); ok {
		return logOptions
	}
	return logHidden
}

// at reports whether the walk is inside exactly these object keys.
func (w *leafWalk) at(keys ...string) bool {
	return slices.EqualFunc(w.stack, keys, func(s pathSeg, key string) bool {
		return !s.isIdx && strings.EqualFold(s.key, key)
	})
}

// logOptionMode judges one log option. Only a string under a known name is
// shown, and an unknown name is assumed to hold a credential. Names match
// exactly, as dockerd reads them, except those Podman reads lowercased that
// decide where logs go: driver, path and the address options.
func logOptionMode(key string, v any) redactMode {
	if _, ok := v.(string); ok {
		name := logopt.OptionName(key)
		switch {
		case logopt.IsAddressOption(name) || name == logopt.CredentialsEndpointOption:
			return logAddress
		// Podman's driver override and log file.
		case name == "driver" || name == "path":
			return redactNone
		case logopt.Replayable[key] || approvalLogOptions[key]:
			return redactNone
		}
	}
	return logHidden
}

// shownLogAddress is logopt.ShownAddress, refusing the request when the
// destination can't be shown.
func shownLogAddress(key, value string) (string, error) {
	shown, ok := logopt.ShownAddress(key, value)
	if !ok {
		return "", notRenderable(ReasonUnshowableAddress, "the %s log option holds an address that can't be shown safely", logopt.OptionName(key))
	}
	return shown, nil
}

// queryLogOption applies the body's log option rules to one key=value entry of
// a logOptions query parameter.
func queryLogOption(option string) (string, error) {
	key, value, ok := strings.Cut(option, "=")
	if !ok {
		return option, nil
	}
	switch logOptionMode(key, value) {
	case redactNone:
		return option, nil
	case logAddress:
		shown, err := shownLogAddress(key, value)
		return key + "=" + shown, err
	}
	return key + "=" + redactedValue, nil
}

// takesLogOptionsQuery reports whether the request is Podman's kube play, which
// takes log options in the query.
func takesLogOptionsQuery(method, path string) bool {
	m, ok := route.Lookup(method, path)
	return ok && m.Class().Hook == route.HookLibpodPlayKube
}

// approvalLogOptions are the options an approver needs to judge where logs go.
// None holds a credential. They are shown here on top of logopt.Replayable,
// which keeps locations out of inspect responses.
var approvalLogOptions = map[string]bool{
	"awslogs-region": true, "awslogs-group": true, "awslogs-stream": true,
	"awslogs-create-group": true, "awslogs-create-stream": true,
	"gcp-project": true, "gcp-meta-zone": true, "gcp-meta-name": true, "gcp-meta-id": true,
	"splunk-index": true, "splunk-source": true, "splunk-sourcetype": true,
	"splunk-capath": true, "splunk-caname": true,
	"syslog-tls-ca-cert": true, "syslog-tls-cert": true, "syslog-tls-key": true,
	"loki-tls-ca-file": true, "loki-tls-cert-file": true, "loki-tls-key-file": true,
}

// atEnvParent reports whether the walk is at the root, or at
// TaskTemplate.ContainerSpec or TaskTemplate.PluginSpec, the objects whose Env
// the engine reads.
func (w *leafWalk) atEnvParent() bool {
	switch len(w.stack) {
	case 0:
		return true
	case 2:
		first, second := w.stack[0], w.stack[1]
		if first.isIdx || second.isIdx || !strings.EqualFold(first.key, "TaskTemplate") {
			return false
		}
		return strings.EqualFold(second.key, "ContainerSpec") || strings.EqualFold(second.key, "PluginSpec")
	}
	return false
}

func (w *leafWalk) walk(v any, mode redactMode) error {
	switch t := v.(type) {
	case *jsonObject:
		if len(t.keys) == 0 {
			return w.emit("{}", true)
		}
		for i, k := range t.keys {
			child := mode
			switch mode {
			case redactNone:
				if child = w.envModeFor(k, t.vals[i]); child == redactNone {
					child = w.logModeFor(k, t.vals[i])
				}
			case logOptions:
				child = logOptionMode(k, t.vals[i])
			}
			w.stack = append(w.stack, pathSeg{key: k})
			err := w.walk(t.vals[i], child)
			w.stack = w.stack[:len(w.stack)-1]
			if err != nil {
				return err
			}
		}
	case []any:
		if len(t) == 0 {
			return w.emit("[]", true)
		}
		for i, e := range t {
			w.stack = append(w.stack, pathSeg{index: i, isIdx: true})
			err := w.walk(e, mode)
			w.stack = w.stack[:len(w.stack)-1]
			if err != nil {
				return err
			}
		}
	case nil:
		return w.emit("null", true)
	case bool:
		if mode == logHidden {
			return w.emit(strconv.QuoteToASCII(redactedValue), false)
		}
		return w.emit(strconv.FormatBool(t), !t)
	case json.Number:
		if mode == logHidden {
			return w.emit(strconv.QuoteToASCII(redactedValue), false)
		}
		if len(t) > MaxRenderValueBytes {
			return notRenderable(ReasonValueTooLong, "a number is %d bytes long", len(t))
		}
		return w.emit(string(t), numberIsZero(string(t)))
	case string:
		if mode == envMap || mode == logHidden {
			return w.emit(strconv.QuoteToASCII(redactedValue), t == "")
		}
		switch mode {
		case envList:
			if name, _, ok := strings.Cut(t, "="); ok {
				t = name + "=" + redactedValue
			}
		case logAddress:
			// logAddress is only set for the value of an option, so the
			// last segment is its name.
			shown, err := shownLogAddress(w.stack[len(w.stack)-1].key, t)
			if err != nil {
				return err
			}
			t = shown
		}
		q, err := quoteBounded("a value", t, MaxRenderValueBytes)
		if err != nil {
			return err
		}
		return w.emit(q, t == "")
	}
	return nil
}

// emit lists one leaf at the current path. Every explicitly present leaf is
// listed, zero-valued or not, so an explicit empty Entrypoint, a pids limit of
// 0 or an empty masked-paths list is visible to the operator.
func (w *leafWalk) emit(value string, zero bool) error {
	if len(w.leaves) >= MaxRenderLeaves {
		return notRenderable(ReasonTooManyLeaves, "the body has more than %d leaves", MaxRenderLeaves)
	}
	path, err := w.renderPath()
	if err != nil {
		return err
	}
	if zero {
		w.zero++
	}
	w.leaves = append(w.leaves, leaf{path: path, value: value})
	return nil
}

func (w *leafWalk) renderPath() (string, error) {
	// Escaping only adds bytes, so the raw size is a lower bound and lets a
	// huge key be refused before it is escaped.
	raw := 0
	for _, s := range w.stack {
		raw += len(s.key)
	}
	if raw > MaxRenderPathBytes {
		return "", notRenderable(ReasonPathTooLong, "a leaf path is over %d bytes", MaxRenderPathBytes)
	}
	if len(w.stack) == 0 {
		return "$", nil
	}
	var b strings.Builder
	for _, s := range w.stack {
		switch {
		case s.isIdx:
			b.WriteString("[" + strconv.Itoa(s.index) + "]")
		case isPlainKey(s.key):
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.key)
		default:
			b.WriteString("[" + strconv.QuoteToASCII(s.key) + "]")
		}
	}
	if b.Len() > MaxRenderPathBytes {
		return "", notRenderable(ReasonPathTooLong, "a leaf path is over %d bytes", MaxRenderPathBytes)
	}
	return b.String(), nil
}

func isPlainKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		plain := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
		if !plain {
			return false
		}
	}
	return true
}

// numberIsZero reports whether a JSON number literal has only zero digits in
// its mantissa, so 0, -0, 0.0 and 0e5 are zero and 1e-999 is not.
func numberIsZero(lit string) bool {
	for i := 0; i < len(lit); i++ {
		switch c := lit[i]; {
		case c == 'e' || c == 'E':
			return true
		case c >= '1' && c <= '9':
			return false
		}
	}
	return true
}
