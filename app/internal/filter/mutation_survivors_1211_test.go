package filter

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func debugCaptureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// logLine returns the one captured log line carrying msg, or "" if none does.
func logLine(out, msg string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, msg) {
			return line
		}
	}
	return ""
}

// assertLogged checks that msg was logged at level with the error attribute
// set to errText, or that it was not logged at all.
func assertLogged(t *testing.T, out, msg, level, errText string, want bool) {
	t.Helper()
	line := logLine(out, msg)
	if !want {
		if line != "" {
			t.Errorf("%q logged, want no log; line: %s", msg, line)
		}
		return
	}
	if line == "" {
		t.Errorf("%q not logged; log:\n%s", msg, out)
		return
	}
	if !strings.Contains(line, "level="+level+" ") {
		t.Errorf("%q logged at the wrong level, want %s; line: %s", msg, level, line)
	}
	if !strings.Contains(line, "error=\""+errText+"\"") && !strings.HasSuffix(line, "error="+errText) {
		t.Errorf("%q missing error attribute %q; line: %s", msg, errText, line)
	}
}

// runRequiredMutations logs a failure to apply or clear the read deadline,
// and only a failure: a success or an unsupported writer logs nothing.
func TestMutationSurvivors1211RunRequiredMutationsDeadlineLogs(t *testing.T) {
	const (
		notApplied = "slowloris read deadline not applied"
		notCleared = "failed to clear slowloris read deadline"
	)
	boom := errors.New("deadline boom")
	tests := []struct {
		name        string
		errs        []error
		wantApplied bool
		wantCleared bool
	}{
		{name: "both succeed", errs: []error{nil, nil}},
		{name: "both unsupported", errs: []error{http.ErrNotSupported, http.ErrNotSupported}},
		{name: "set fails", errs: []error{boom, nil}, wantApplied: true},
		{name: "clear fails", errs: []error{nil, boom}, wantCleared: true},
		{name: "both fail", errs: []error{boom, boom}, wantApplied: true, wantCleared: true},
		{name: "set unsupported, clear fails", errs: []error{http.ErrNotSupported, boom}, wantCleared: true},
	}
	enforce := newContainerCreateMutationPolicy(newMutationEngine(enforceLabelMutation()))
	entry := requestInspectPolicy{
		method: http.MethodPost, hook: route.HookContainerCreate,
		inspect:         func(*slog.Logger, *http.Request, string) (string, error) { return "", nil },
		errorLogMessage: "x", denyReasonOnError: "unable to apply mutations",
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, buf := debugCaptureLogger()
			policy := runtimePolicy{requiredMutations: []requiredMutation{{policy: entry, mutation: enforce}}}
			w := &sequencedDeadlineWriter{ResponseWriter: httptest.NewRecorder(), errs: tt.errs}
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{}`))
			reason, code, status, failed := runRequiredMutations(policy, logger, w, req, "/containers/create")
			if reason != "" || code != "" || status != 0 || failed {
				t.Fatalf("got (%q, %q, %d, %v), want a clean pass", reason, code, status, failed)
			}
			if w.calls != 2 {
				t.Fatalf("SetReadDeadline calls = %d, want 2", w.calls)
			}
			out := buf.String()
			assertLogged(t, out, notApplied, "DEBUG", boom.Error(), tt.wantApplied)
			assertLogged(t, out, notCleared, "ERROR", boom.Error(), tt.wantCleared)
		})
	}
}

func TestMutationSurvivors1211PinContainerUpdateTarget(t *testing.T) {
	const id = "0123456789abcdef"
	tests := []struct {
		name      string
		path      string
		normPath  string
		rawPath   bool
		withMeta  bool
		wantPath  string
		wantNorm  string
		wantOK    bool
		identInID string
	}{
		{name: "docker path, meta present", path: "/containers/web/update", normPath: "/containers/web/update", withMeta: true, wantPath: "/containers/" + id + "/update", wantNorm: "/containers/" + id + "/update", wantOK: true},
		{name: "docker path, no meta", path: "/containers/web/update", normPath: "/containers/web/update", wantPath: "/containers/" + id + "/update", wantOK: true},
		{name: "libpod path, meta present", path: "/libpod/containers/web/update", normPath: "/libpod/containers/web/update", withMeta: true, wantPath: "/libpod/containers/" + id + "/update", wantNorm: "/libpod/containers/" + id + "/update", wantOK: true},
		{name: "libpod path, no meta", path: "/libpod/containers/web/update", normPath: "/libpod/containers/web/update", wantPath: "/libpod/containers/" + id + "/update", wantOK: true},
		{name: "escaped docker path clears RawPath", path: "/containers/%77eb/update", normPath: "/containers/web/update", rawPath: true, withMeta: true, wantPath: "/containers/" + id + "/update", wantNorm: "/containers/" + id + "/update", wantOK: true},
		{name: "escaped libpod path clears RawPath", path: "/libpod/containers/%77eb/update", normPath: "/libpod/containers/web/update", rawPath: true, withMeta: true, wantPath: "/libpod/containers/" + id + "/update", wantNorm: "/libpod/containers/" + id + "/update", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("pinContainerUpdateTarget panicked: %v", p)
				}
			}()
			req := httptest.NewRequest(http.MethodPost, tt.path, nil)
			if tt.rawPath && req.URL.RawPath == "" {
				t.Fatalf("setup: %q left RawPath empty", tt.path)
			}
			meta := &logging.RequestMeta{}
			if tt.withMeta {
				req = req.WithContext(logging.WithMeta(req.Context(), meta))
			}
			ok := pinContainerUpdateTarget(req, tt.normPath, "web", id)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if req.URL.Path != tt.wantPath {
				t.Errorf("URL.Path = %q, want %q", req.URL.Path, tt.wantPath)
			}
			if req.URL.RawPath != "" {
				t.Errorf("URL.RawPath = %q, want empty", req.URL.RawPath)
			}
			if meta.NormPath != tt.wantNorm {
				t.Errorf("meta.NormPath = %q, want %q", meta.NormPath, tt.wantNorm)
			}
		})
	}
}

// The update's unified keys are written over the stored map, whichever of the
// two holds more keys.
func TestMutationSurvivors1211OverlayUnifiedMergesPersistedAndPatch(t *testing.T) {
	tests := []struct {
		name      string
		persisted map[string]string
		patch     map[string]string
		wantMem   int64
		wantPids  int64
		wantQuota int64
		wantPer   int64
	}{
		{name: "empty persisted, two keys", persisted: nil, patch: map[string]string{"memory.max": "1048576", "pids.max": "64"}, wantMem: 1048576, wantPids: 64},
		{name: "one persisted, three keys", persisted: map[string]string{"memory.max": "2097152"}, patch: map[string]string{"memory.max": "1048576", "pids.max": "64", "cpu.max": "max"}, wantMem: 1048576, wantPids: 64},
		{name: "persisted only keys survive", persisted: map[string]string{"memory.max": "2097152", "pids.max": "8"}, patch: map[string]string{"cpu.max": "50000 100000"}, wantMem: 2097152, wantPids: 8, wantQuota: 50000, wantPer: 100000},
		{name: "patch key wins over persisted", persisted: map[string]string{"pids.max": "8"}, patch: map[string]string{"pids.max": "16"}, wantPids: 16},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("overlayLibpodContainerUpdateResources panicked: %v", p)
				}
			}()
			var effective containerCreateHostConfig
			overlayLibpodContainerUpdateResources(&effective, libpodContainerUpdateResourcePatch{Unified: tt.patch}, tt.persisted, ContainerUpdateOptions{})
			if effective.Memory != tt.wantMem {
				t.Errorf("Memory = %d, want %d", effective.Memory, tt.wantMem)
			}
			if effective.CpuQuota != tt.wantQuota || effective.CpuPeriod != tt.wantPer {
				t.Errorf("CpuQuota/CpuPeriod = %d/%d, want %d/%d", effective.CpuQuota, effective.CpuPeriod, tt.wantQuota, tt.wantPer)
			}
			if effective.PidsLimit == nil || *effective.PidsLimit != tt.wantPids {
				if tt.wantPids != 0 || effective.PidsLimit != nil {
					t.Errorf("PidsLimit = %v, want %d", effective.PidsLimit, tt.wantPids)
				}
			}
		})
	}
}

// The ambiguity message names the two keys in sorted order, whichever one the
// map yields first.
func TestMutationSurvivors1211ValidateQueryConstraintsKeyOrder(t *testing.T) {
	tests := []struct {
		name  string
		query map[string][]string
		want  string
	}{
		{"upper sorts before lower", map[string][]string{"Foo": {"a"}, "foo": {"b"}}, `query keys "Foo" and "foo" differ only in letter case, which is ambiguous`},
		{"mixed case pair", map[string][]string{"ALL": {"1"}, "All": {"1"}}, `query keys "ALL" and "All" differ only in letter case, which is ambiguous`},
		{"three-way, first pair reported sorted", map[string][]string{"Z": {"1"}, "z": {"1"}}, `query keys "Z" and "z" differ only in letter case, which is ambiguous`},
	}
	for _, tt := range tests {
		// Map iteration order is random and cannot be pinned from a test, so
		// repeat until both orders have been seen (the miss odds are 2^-255).
		for i := 0; i < 256; i++ {
			err := ValidateQueryConstraints(tt.query)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("%s: err = %v, want %q", tt.name, err, tt.want)
			}
		}
	}
}

// The literal prefix is a fast reject in front of the segment and regex
// matchers: a path that lacks it is turned away without consulting them.
// Rules are cloned with a prefix the real matcher would not demand, so the
// gate is the only thing that can reject.
func TestMutationSurvivors1211LiteralPrefixGate(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
	}{
		{"segment glob", "/containers/*/json", "/containers/abc/json"},
		{"regex", "/containers/**/json", "/containers/a/b/json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, err := CompileRule(Rule{Methods: []string{http.MethodGet}, Pattern: tt.pattern, Action: ActionAllow})
			if err != nil {
				t.Fatal(err)
			}
			if !matchesGET(rule, tt.path) {
				t.Fatalf("control: %q does not match %q", tt.pattern, tt.path)
			}
			gated := *rule
			gated.literalPrefix = "/images/"
			if matchesGET(&gated, tt.path) {
				t.Errorf("a path missing the literal prefix still matched %q", tt.pattern)
			}
			sameHead := *rule
			sameHead.literalPrefix = "/containers/"
			if !matchesGET(&sameHead, tt.path) {
				t.Errorf("a path carrying the literal prefix did not match %q", tt.pattern)
			}
		})
	}
}

// denyServiceGuard logs a failed response write, and only a failed one.
func TestMutationSurvivors1211DenyServiceGuardLogsWriteFailure(t *testing.T) {
	const msg = "failed to encode service guard denial response"
	tests := []struct {
		name    string
		writer  func(http.ResponseWriter) http.ResponseWriter
		wantLog bool
	}{
		{"write succeeds", func(w http.ResponseWriter) http.ResponseWriter { return w }, false},
		{"write fails", func(w http.ResponseWriter) http.ResponseWriter { return brokenPipeWriter{w} }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, buf := debugCaptureLogger()
			g := &resourceLimitGuard{logger: logger}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/services/create", nil)
			wrote := g.denyServiceGuard(tt.writer(rec), req, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, "service denied: lookup failed", DenyResponseVerbosityVerbose)
			if !wrote {
				t.Fatal("denyServiceGuard reported no response written")
			}
			assertLogged(t, buf.String(), msg, "ERROR", "broken pipe", tt.wantLog)
		})
	}
}

func matchesGET(cr *CompiledRule, path string) bool {
	return cr.matchesNormalizedUpperWithBit(http.MethodGet, httpMethodBit(http.MethodGet), path)
}
