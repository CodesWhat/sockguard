package filter

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// Tests in this file pin security-decision survivors from the MUT-1 mutation
// triage (.planning/mut1-triage.md).

func TestCountAllowedBounds(t *testing.T) {
	t.Parallel()
	five, unbounded := 5, -1
	for _, tt := range []struct {
		name     string
		reqCount int
		max      *int
		want     bool
	}{
		{"no bound", 99, nil, true},
		{"unbounded sentinel", 99, &unbounded, true},
		{"zero within bound", 0, &five, true},
		{"at the bound", 5, &five, true},
		{"past the bound", 6, &five, false},
		{"negative count means all devices", -1, &five, false},
	} {
		if got := countAllowed(tt.reqCount, tt.max); got != tt.want {
			t.Errorf("%s: countAllowed(%d) = %v, want %v", tt.name, tt.reqCount, got, tt.want)
		}
	}
}

func TestIsNumericIDDigitBounds(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{
		"0":           true,
		"9":           true,
		"1000":        true,
		"4294967295":  true,
		"4294967296":  false,
		"/":           false, // the byte before '0'
		":":           false, // the byte after '9'
		"":            false,
		"root":        false,
		"-1":          false,
		"1000:daemon": false,
	} {
		if got := isNumericID(id); got != want {
			t.Errorf("isNumericID(%q) = %v, want %v", id, got, want)
		}
	}
}

// A path-like bind with no ":destination" is an anonymous volume, not a host
// source, so the backslash and drive-letter guards (which need a second field)
// stay out of it.
func TestDenyBindSpecReasonSinglePartBind(t *testing.T) {
	t.Parallel()
	p := newContainerCreatePolicy(ContainerCreateOptions{})
	for _, bind := range []string{`\a`, "c", "/anonymous"} {
		if got := p.denyBindSpecReason(bind); got != "" {
			t.Errorf("denyBindSpecReason(%q) = %q, want no denial for a single-field spec", bind, got)
		}
	}
}

// -1 is the "any number of devices" sentinel on both Count and MaxCount, so a
// request that names device IDs still matches an entry bounded only by it.
// A real bound never admits IDs, which bypass Count in the daemon.
func TestDeviceRequestAllowedUnboundedSentinelAcceptsDeviceIDs(t *testing.T) {
	t.Parallel()
	unbounded, one := -1, 1
	allowed := func(entry AllowedDeviceRequestEntry, req dockerDeviceRequest) bool {
		p := newContainerCreatePolicy(ContainerCreateOptions{AllowedDeviceRequests: []AllowedDeviceRequestEntry{entry}})
		return deviceRequestAllowed(req, "nvidia", p.allowedDeviceRequests)
	}
	withIDs := dockerDeviceRequest{Driver: "nvidia", DeviceIDs: []string{"GPU-1"}}
	if !allowed(AllowedDeviceRequestEntry{Driver: "nvidia", MaxCount: &unbounded}, withIDs) {
		t.Error("max_count -1 with a named device ID was refused, want it matched")
	}
	allCount := dockerDeviceRequest{Driver: "nvidia", Count: -1, DeviceIDs: []string{"GPU-1"}}
	if !allowed(AllowedDeviceRequestEntry{Driver: "nvidia", Count: &unbounded}, allCount) {
		t.Error("count -1 with a named device ID was refused, want it matched")
	}
	if allowed(AllowedDeviceRequestEntry{Driver: "nvidia", MaxCount: &one}, withIDs) {
		t.Error("max_count 1 with a named device ID was allowed, want the count bound to refuse IDs")
	}
	if allowed(AllowedDeviceRequestEntry{Driver: "nvidia", Count: &one}, dockerDeviceRequest{Driver: "nvidia", Count: 1, DeviceIDs: []string{"GPU-1"}}) {
		t.Error("count 1 with a named device ID was allowed, want the count bound to refuse IDs")
	}
}

func TestParsePushDestinationBoundaries(t *testing.T) {
	t.Parallel()
	// A single dotted component is a Docker Hub repository, not a registry host.
	for _, ref := range []string{"example.com", "localhost", "app"} {
		got := parsePushDestination(ref, false)
		if got.problem != pushDestinationOK || got.qualified || got.host != "docker.io" {
			t.Errorf("parsePushDestination(%q) = %+v, want unqualified docker.io", ref, got)
		}
	}
	if got := parsePushDestination("example.com/app", false); got.problem != pushDestinationOK || !got.qualified || got.host != "example.com" {
		t.Errorf("parsePushDestination(example.com/app) = %+v, want qualified example.com", got)
	}

	// The repository path is capped at 255 bytes.
	if got := parsePushDestination("ghcr.io/"+strings.Repeat("a", 255), false); got.problem != pushDestinationOK {
		t.Errorf("255-byte repository = %+v, want it accepted", got)
	}
	if got := parsePushDestination("ghcr.io/"+strings.Repeat("a", 256), false); got.problem != pushDestinationInvalid {
		t.Errorf("256-byte repository = %+v, want it refused", got)
	}

	// The whole reference is capped at 1024 bytes.
	host := strings.Repeat("a", 1019) + ".io" // 1022 bytes, plus "/x" is 1024
	if got := parsePushDestination(host+"/x", false); got.problem != pushDestinationOK {
		t.Errorf("1024-byte reference = %+v, want it accepted", got)
	}
	if got := parsePushDestination("a"+host+"/x", false); got.problem != pushDestinationInvalid {
		t.Errorf("1025-byte reference = %+v, want it refused", got)
	}

	// A numeric port is a port, any other suffix before a slash is a transport.
	for _, ref := range []string{"reg.io:0/x", "reg.io:9/x", "reg.io:5000/x"} {
		if got := parsePushDestination(ref, false); got.problem != pushDestinationOK || got.host != strings.Split(ref, "/")[0] {
			t.Errorf("parsePushDestination(%q) = %+v, want a host:port destination", ref, got)
		}
	}
	for _, ref := range []string{"reg.io:/x", "reg.io::/x", "reg.io:a/x", "reg.io:/9/x"} {
		if got := parsePushDestination(ref, false); got.problem == pushDestinationOK {
			t.Errorf("parsePushDestination(%q) = %+v, want it refused", ref, got)
		}
	}
}

func TestSpoolBudgetReserveBounds(t *testing.T) {
	t.Parallel()
	b := newSpoolBudget(10)
	if !b.reserve(0) {
		t.Error("reserve(0) refused, want a zero-byte reservation accepted")
	}
	if b.reserve(-1) {
		t.Error("reserve(-1) accepted, want it refused")
	}
	if !b.reserve(10) {
		t.Error("reserve up to the limit refused, want it accepted")
	}
	if b.reserve(1) {
		t.Error("reserve past the limit accepted, want it refused")
	}
	b.release(10)
	if !b.reserve(10) {
		t.Error("reserve after release refused, want the budget returned")
	}
}

// An empty chunked start body carries nothing to refuse: only bytes the daemon
// would read as a HostConfig are denied.
func TestContainerStartEmptyChunkedBodyIsAllowed(t *testing.T) {
	t.Parallel()
	status, reached := startThroughMiddleware(t, http.MethodPost, "/containers/abc/start", strings.NewReader(""), true)
	if status != http.StatusNoContent || !reached {
		t.Fatalf("status = %d, reached = %v, want 204 and reached", status, reached)
	}
}

// Only a 2xx exec-create response records a session: 299 does, 300 does not.
// A response of exactly the read bound is parsed; one byte more is left alone.
func TestExecSessionRegistryModifyResponseBounds(t *testing.T) {
	t.Parallel()
	pad := func(total int) string {
		prefix := `{"Id":"` + sessionIDA + `","pad":"`
		suffix := `"}`
		return prefix + strings.Repeat("x", total-len(prefix)-len(suffix)) + suffix
	}
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"299 records", 299, `{"Id":"` + sessionIDA + `"}`, true},
		{"300 does not", 300, `{"Id":"` + sessionIDA + `"}`, false},
		{"exactly the read bound records", http.StatusCreated, pad(maxExecCreateResponseBytes), true},
		{"one byte past the read bound does not", http.StatusCreated, pad(maxExecCreateResponseBytes + 1), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
			resp := createResponse(http.MethodPost, "/containers/abc/exec", tt.status, io.NopCloser(strings.NewReader(tt.body)), "ci")
			if err := r.ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse() = %v", err)
			}
			if got := r.Authorize(sessionIDA, "ci"); got != tt.want {
				t.Fatalf("recorded = %v, want %v", got, tt.want)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil || string(got) != tt.body {
				t.Fatalf("restored body differs (err %v, %d bytes, want %d)", err, len(got), len(tt.body))
			}
		})
	}
}

// A hold rule with no query constraints does not read the query, so a
// malformed query string cannot make its scope fail.
func TestHoldScopeHoldsIgnoresQueryWhenRuleHasNoQueryConstraints(t *testing.T) {
	t.Parallel()
	cr := mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/x", Action: ActionDeny, Hold: true})
	if !cr.HoldScopeHolds("signal=%zz", nil) {
		t.Fatal("HoldScopeHolds with an unparseable query on an unconstrained rule = false, want true")
	}
}
