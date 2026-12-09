package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/otlp"
	"github.com/codeswhat/sockguard/v3/app/internal/sdnotify"
	"github.com/codeswhat/sockguard/v3/app/internal/ui"
)

// These tests pin gremlins survivors from the 2026-12-05 run of the cmd
// package. Each one fails under the named mutation.

// syncLogBuffer is a goroutine-safe log sink for tests that read the log while
// serve is still running.
type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// credential.go writeCredentialText, `if out != nil` on a stdout write error.
// Without --out the secret was never shown, so the error must say so. With
// --out the credential is safe in the file and the raw error passes through.
func TestWriteCredentialTextWriteFailureMessage(t *testing.T) {
	cred, err := headercredential.Generate("team-a")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("stdout mode says the credential was not shown", func(t *testing.T) {
		err := writeCredentialText(failingWriter{}, io.Discard, "team-a", cred, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "the credential was not shown") {
			t.Fatalf("error = %v, want the not-shown warning", err)
		}
		if !strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("error = %v, want the cause wrapped", err)
		}
	})

	t.Run("file mode passes the raw error through", func(t *testing.T) {
		out := &credentialFile{path: filepath.Join(t.TempDir(), "cred")}
		err := writeCredentialText(failingWriter{}, io.Discard, "team-a", cred, nil, out)
		if err == nil || err.Error() != "broken pipe" {
			t.Fatalf("error = %v, want the raw write error", err)
		}
	})
}

// known_route_warnings.go loadKnownAPIRoutes, `FindAllStringIndex(path, -1)`.
// With a limit of +1 only the first parameter of a route is expanded, so the
// second one stays a literal and the route's machine stops accepting real
// requests. The route is checked on its own, because the sibling
// /libpod/manifests/{name:.*} route would otherwise accept the same path.
func TestKnownRoutesExpandEveryParameter(t *testing.T) {
	routes, err := loadKnownAPIRoutes()
	if err != nil {
		t.Fatal(err)
	}
	const routePath = "/libpod/manifests/{name:.*}/registry/{destination:.*}"
	var route *knownAPIRoute
	for i := range routes {
		if routes[i].Method == http.MethodPost && routes[i].Path == routePath {
			route = &routes[i]
		}
	}
	if route == nil {
		t.Fatalf("catalog has no POST %s route", routePath)
	}
	const concrete = "/libpod/manifests/list/registry/example.com/app"
	target, err := compileCatalogRuleMachine(concrete, "allow")
	if err != nil {
		t.Fatal(err)
	}
	var budget catalogReachabilityBudget
	witness, result := catalogAllowWitness([]catalogRuleMachine{route.machine, target}, &budget)
	if result != catalogReachable || witness != concrete {
		t.Fatalf("two-parameter route does not accept a concrete path: witness %q, result %v", witness, result)
	}
}

// match_body.go attachMatchBodyFile: the declared length is -1 unless the
// source is a regular file, in which case it is the file size.
func TestAttachMatchBodyFileContentLength(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "body.json")
	if err := os.WriteFile(regular, []byte(`{"Image":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		source string
		want   int64
	}{
		{"stdin is unsized", "-", -1},
		{"regular file reports its size", regular, int64(len(`{"Image":"x"}`))},
		{"directory is not a regular file", dir, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &cobra.Command{}
			cmd.SetIn(strings.NewReader("{}"))
			req, err := http.NewRequest(http.MethodPost, "/containers/create", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := attachMatchBodyFile(cmd, tt.source, req); err != nil {
				t.Fatalf("attachMatchBodyFile: %v", err)
			}
			if req.Body != nil {
				t.Cleanup(func() { _ = req.Body.Close() })
			}
			if req.ContentLength != tt.want {
				t.Fatalf("ContentLength = %d, want %d", req.ContentLength, tt.want)
			}
		})
	}
}

// match_body.go writeMatchBody: the note line prints only when there is a note.
func TestWriteMatchBodyNoteLine(t *testing.T) {
	label := func(s string) string { return fmt.Sprintf("%-10s", s) }

	var withNote bytes.Buffer
	writeMatchBody(&withNote, label, &matchBody{Source: "stdin", Decision: "skipped", Note: "stopped before inspection"})
	if !strings.Contains(withNote.String(), "stopped before inspection") {
		t.Fatalf("note missing from output:\n%s", withNote.String())
	}

	var noNote bytes.Buffer
	writeMatchBody(&noNote, label, &matchBody{Source: "stdin", Decision: "allow"})
	if got := strings.Count(noNote.String(), "\n"); got != 2 {
		t.Fatalf("a body with no note printed %d lines, want 2 (source and decision):\n%s", got, noNote.String())
	}
}

// match_explain.go matchVisibility.empty: any single list makes it non-empty.
func TestMatchVisibilityEmpty(t *testing.T) {
	tests := []struct {
		name string
		v    matchVisibility
		want bool
	}{
		{"nothing set", matchVisibility{}, true},
		{"labels only", matchVisibility{VisibleResourceLabels: []string{"a"}}, false},
		{"name patterns only", matchVisibility{NamePatterns: []string{"a"}}, false},
		{"image patterns only", matchVisibility{ImagePatterns: []string{"a"}}, false},
		{"networks only", matchVisibility{VisibleNetworks: []string{"a"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.v.empty(); got != tt.want {
				t.Fatalf("empty() = %v, want %v", got, tt.want)
			}
		})
	}
}

// match_explain.go describeMatchVisibility: a list shows up only when set.
func TestDescribeMatchVisibilityOnlyShowsSetLists(t *testing.T) {
	tests := []struct {
		name string
		v    matchVisibility
		want string
	}{
		{"empty", matchVisibility{}, ""},
		{"labels", matchVisibility{VisibleResourceLabels: []string{"a", "b"}}, "labels a,b"},
		{"names", matchVisibility{NamePatterns: []string{"web-*"}}, "names web-*"},
		{"images", matchVisibility{ImagePatterns: []string{"app:*"}}, "images app:*"},
		{"networks", matchVisibility{VisibleNetworks: []string{"net1"}}, "networks net1"},
		{"all", matchVisibility{VisibleResourceLabels: []string{"l"}, NamePatterns: []string{"n"}, ImagePatterns: []string{"i"}, VisibleNetworks: []string{"w"}}, "labels l; names n; images i; networks w"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describeMatchVisibility(tt.v); got != tt.want {
				t.Fatalf("describeMatchVisibility() = %q, want %q", got, tt.want)
			}
		})
	}
}

// match_explain.go explainMatchResponse: the visibility note appears exactly
// when a root or profile list is configured.
func TestExplainMatchResponseVisibilityNote(t *testing.T) {
	root := config.Defaults()
	root.Response.NamePatterns = []string{"root-*"}
	none := config.Defaults()
	profileOnly := config.Defaults()
	profile := &config.ClientProfileConfig{Name: "p"}
	profile.Response.NamePatterns = []string{"p-*"}
	emptyProfile := &config.ClientProfileConfig{Name: "empty"}

	tests := []struct {
		name        string
		cfg         *config.Config
		profile     *config.ClientProfileConfig
		wantRoot    bool
		wantProfile bool
		wantNote    bool
	}{
		{"nothing configured", &none, nil, false, false, false},
		{"profile without lists", &none, emptyProfile, false, false, false},
		{"root list only", &root, nil, true, false, true},
		{"root list with an empty profile", &root, emptyProfile, true, false, true},
		{"profile list only", &profileOnly, profile, false, true, true},
		{"both", &root, profile, true, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := explainMatchResponse(tt.cfg, tt.profile)
			if (got.Root != nil) != tt.wantRoot || (got.Profile != nil) != tt.wantProfile {
				t.Fatalf("Root = %v, Profile = %v, want root=%v profile=%v", got.Root, got.Profile, tt.wantRoot, tt.wantProfile)
			}
			if (got.Visibility != "") != tt.wantNote {
				t.Fatalf("Visibility = %q, want note=%v", got.Visibility, tt.wantNote)
			}
		})
	}
}

// match_explain.go matchNotInspected: the certificate / unix peer caveat is
// only added when the run chose a profile by IP (or fell to none with an IP)
// and the config assigns profiles another way.
func TestMatchNotInspectedProfileSelectionCaveat(t *testing.T) {
	withCert := config.Defaults()
	withCert.Clients.ClientCertificateProfiles = []config.ClientCertificateProfileAssignmentConfig{{}}
	withPeer := config.Defaults()
	withPeer.Clients.UnixPeerProfiles = []config.ClientUnixPeerProfileAssignmentConfig{{}}
	plain := config.Defaults()

	const caveat = "client certificate and unix peer"
	tests := []struct {
		name      string
		cfg       *config.Config
		selection matchSelection
		want      bool
	}{
		{"source ip with certificate profiles", &withCert, matchSelection{Strategy: matchSelectionSourceIP, SourceIP: "10.0.0.1"}, true},
		{"source ip with unix peer profiles", &withPeer, matchSelection{Strategy: matchSelectionSourceIP, SourceIP: "10.0.0.1"}, true},
		{"source ip with neither", &plain, matchSelection{Strategy: matchSelectionSourceIP, SourceIP: "10.0.0.1"}, false},
		{"default profile with certificate profiles", &withCert, matchSelection{Strategy: matchSelectionDefaultProfile}, true},
		{"none with an ip and certificate profiles", &withCert, matchSelection{Strategy: matchSelectionNone, SourceIP: "10.0.0.1"}, true},
		{"none without an ip", &withCert, matchSelection{Strategy: matchSelectionNone}, false},
		{"explicit profile with an ip", &withCert, matchSelection{Strategy: matchSelectionExplicit, Profile: "p", SourceIP: "10.0.0.1"}, false},
		{"explicit profile", &withCert, matchSelection{Strategy: matchSelectionExplicit, Profile: "p"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			joined := strings.Join(matchNotInspected(tt.cfg, tt.selection, nil), "\n")
			if got := strings.Contains(joined, caveat); got != tt.want {
				t.Fatalf("caveat present = %v, want %v:\n%s", got, tt.want, joined)
			}
		})
	}
}

// match_explain.go writeMatchExplanation: the "none matched" line, and the
// visibility note line, each appear only when they have something to say.
func TestWriteMatchExplanationConditionalLines(t *testing.T) {
	label := func(s string) string { return fmt.Sprintf("%-16s", s) }
	render := func(result matchResult) string {
		var b bytes.Buffer
		writeMatchExplanation(&b, ui.New(&b), label, result)
		return b.String()
	}

	t.Run("no profile matched an ip", func(t *testing.T) {
		got := render(matchResult{Selection: &matchSelection{Strategy: matchSelectionNone, SourceIP: "192.0.2.9"}})
		if !strings.Contains(got, "none matched 192.0.2.9, root rules ran") {
			t.Fatalf("missing none-matched line:\n%s", got)
		}
	})
	t.Run("no selector given", func(t *testing.T) {
		got := render(matchResult{Selection: &matchSelection{Strategy: matchSelectionNone}})
		if strings.Contains(got, "none matched") || strings.Contains(got, "Profile:") {
			t.Fatalf("a run with no selector must not print a profile line:\n%s", got)
		}
	})
	t.Run("visibility note", func(t *testing.T) {
		with := render(matchResult{Response: &matchResponsePolicy{Visibility: "configured lists only"}})
		if !strings.Contains(with, "configured lists only") {
			t.Fatalf("visibility note missing:\n%s", with)
		}
		without := render(matchResult{Response: &matchResponsePolicy{}})
		if strings.Contains(without, "configured lists only") || strings.Count(without, "\n") != 1 {
			t.Fatalf("an empty visibility must print only the redaction line:\n%s", without)
		}
	})
}

// policy_suggest.go collectSuggestions, `stats.Lines >= suggestMaxLines`: the
// cap is on lines read, so exactly the cap is complete and one more truncates.
func TestCollectSuggestionsLineCapBoundary(t *testing.T) {
	t.Run("exactly the cap is not truncated", func(t *testing.T) {
		_, stats, err := collectSuggestions(strings.NewReader(strings.Repeat("x\n", suggestMaxLines)))
		if err != nil {
			t.Fatal(err)
		}
		if stats.Truncated || stats.Lines != suggestMaxLines {
			t.Fatalf("Truncated = %v, Lines = %d, want false and %d", stats.Truncated, stats.Lines, suggestMaxLines)
		}
	})
	t.Run("one past the cap truncates at the cap", func(t *testing.T) {
		_, stats, err := collectSuggestions(strings.NewReader(strings.Repeat("x\n", suggestMaxLines+1)))
		if err != nil {
			t.Fatal(err)
		}
		if !stats.Truncated || stats.Lines != suggestMaxLines {
			t.Fatalf("Truncated = %v, Lines = %d, want true and %d", stats.Truncated, stats.Lines, suggestMaxLines)
		}
	})
}

// policy_suggest.go renderSuggestions: the explicit-deny and other-layer
// header lines print only for a non-zero count.
func TestRenderSuggestionsOmitsZeroCountNotices(t *testing.T) {
	out, err := renderSuggestions(nil, suggestStats{})
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"explicit deny rule", "body inspection, ownership"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("zero counts printed %q:\n%s", unwanted, out)
		}
	}

	out, err = renderSuggestions(nil, suggestStats{ExplicitDeny: 2, OtherLayer: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 would-deny request(s) matched an explicit deny rule", "3 would-deny request(s) came from body inspection"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

// policy_suggest.go suggestProfileLabel, `len(name) > 64`: a 64 byte name is
// printed, a 65 byte one is replaced.
func TestSuggestProfileLabelLengthBoundary(t *testing.T) {
	at := strings.Repeat("a", 64)
	if got := suggestProfileLabel(at); got != at {
		t.Fatalf("64 byte name = %q, want it unchanged", got)
	}
	if got := suggestProfileLabel(at + "a"); got != "(unprintable)" {
		t.Fatalf("65 byte name = %q, want the placeholder", got)
	}
}

// report.go configFlagChanged: a --config flag declared on the root only (not
// persistent) is still found from a subcommand, and a command tree without the
// flag reports unchanged instead of panicking.
func TestConfigFlagChangedFallsBackToRoot(t *testing.T) {
	root := &cobra.Command{Use: "root"}
	root.Flags().String("config", "", "")
	child := &cobra.Command{Use: "child"}
	root.AddCommand(child)

	if configFlagChanged(child) {
		t.Fatal("unchanged root flag reported as changed")
	}
	if err := root.Flags().Set("config", "x.yaml"); err != nil {
		t.Fatal(err)
	}
	if !configFlagChanged(child) {
		t.Fatal("a changed root-level --config flag was not seen from the subcommand")
	}

	bare := &cobra.Command{Use: "bare"}
	if configFlagChanged(bare) {
		t.Fatal("a command with no config flag reported as changed")
	}
}

// serve_listeners.go hijackedConnTracker: ending the last handler must wake
// waitHandlers at once rather than leave it to ride out the context.
func TestHijackedConnTrackerWaitWakesWhenLastHandlerEnds(t *testing.T) {
	tracker := &hijackedConnTracker{}
	id := tracker.beginHandler(func() {})
	if id == 0 {
		t.Fatal("beginHandler returned the reserved zero id")
	}
	second := tracker.beginHandler(func() {})
	if second == id || second == 0 {
		t.Fatalf("second id = %d, want a distinct non-zero id (first %d)", second, id)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type waitResult struct {
		remaining int
		err       error
	}
	done := make(chan waitResult, 1)
	go func() {
		remaining, err := tracker.waitHandlers(ctx)
		done <- waitResult{remaining, err}
	}()

	// Give the waiter time to park, then end the handlers one by one. The
	// first end must not release it; the last must.
	time.Sleep(50 * time.Millisecond)
	tracker.endHandler(id)
	select {
	case got := <-done:
		t.Fatalf("waitHandlers returned with a handler still running: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
	tracker.endHandler(second)
	select {
	case got := <-done:
		if got.remaining != 0 || got.err != nil {
			t.Fatalf("waitHandlers = %+v, want 0 remaining and no error", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitHandlers did not wake when the last handler ended")
	}
}

// serve.go withClientACLStage, `stage != StageIdentity`: the label ACL warning
// belongs to the stages that evaluate labels, not the identity-only stage. Not
// parallel: it resets the process-wide once guard.
func TestWithClientACLStageWarnsOnlyForLabelStages(t *testing.T) {
	t.Cleanup(func() { labelACLWarnOnce = sync.Once{} })

	cfg := config.Defaults()
	cfg.Clients.ContainerLabels.Enabled = true

	var identity bytes.Buffer
	labelACLWarnOnce = sync.Once{}
	withClientACLStage(&cfg, nil, slog.New(slog.NewTextHandler(&identity, nil)), clientacl.StageIdentity)
	if identity.Len() != 0 {
		t.Fatalf("identity stage logged the label warning: %q", identity.String())
	}

	var labels bytes.Buffer
	labelACLWarnOnce = sync.Once{}
	withClientACLStage(&cfg, nil, slog.New(slog.NewTextHandler(&labels, nil)), clientacl.StageLabels)
	if !strings.Contains(labels.String(), "container-label ACLs are enabled") {
		t.Fatalf("labels stage did not log the label warning: %q", labels.String())
	}
}

// serve.go buildServeHandlerLayersWithRuntime, `len(localPaths) > 0`: the
// local-endpoint label layer exists only when there is a local endpoint to
// protect.
func TestLocalEndpointLabelLayerNeedsALocalEndpoint(t *testing.T) {
	layerNames := func(cfg *config.Config) []string {
		var names []string
		for _, layer := range buildServeHandlerLayers(cfg, newDiscardLogger(), nil, nil, newServeTestDeps(), nil) {
			names = append(names, layer.name)
		}
		return names
	}
	has := func(names []string, want string) bool {
		for _, n := range names {
			if n == want {
				return true
			}
		}
		return false
	}

	t.Run("no local endpoints", func(t *testing.T) {
		cfg := testServeConfig()
		cfg.Upstream.Socket = shortSocketPath(t, "lep-none")
		cfg.Clients.ContainerLabels.Enabled = true
		cfg.Health.Enabled = false
		cfg.Metrics.Enabled = false
		if names := layerNames(cfg); has(names, "withLocalEndpointLabelACL") {
			t.Fatalf("label layer added with no local endpoint to protect: %v", names)
		}
	})
	t.Run("health endpoint", func(t *testing.T) {
		cfg := testServeConfig()
		cfg.Upstream.Socket = shortSocketPath(t, "lep-health")
		cfg.Clients.ContainerLabels.Enabled = true
		cfg.Health.Enabled = true
		if names := layerNames(cfg); !has(names, "withLocalEndpointLabelACL") {
			t.Fatalf("label layer missing with the health endpoint enabled: %v", names)
		}
	})
}

// serve.go startSystemdNotify, `err != nil` after Ready: a failed READY is
// logged, a delivered one is not.
func TestStartSystemdNotifyLogsReadyFailureOnly(t *testing.T) {
	t.Run("unreachable notify socket", func(t *testing.T) {
		t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "absent.sock"))
		var logs syncLogBuffer
		stop := startSystemdNotify(context.Background(), sdnotify.New(os.Getenv), nil, slog.New(slog.NewTextHandler(&logs, nil)))
		stop()
		if !strings.Contains(logs.String(), "systemd READY notification failed") {
			t.Fatalf("a failed READY was not logged: %q", logs.String())
		}
	})
	t.Run("listening notify socket", func(t *testing.T) {
		path := shortSocketPath(t, "sdn-ready")
		conn, err := net.ListenPacket("unixgram", path)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		t.Setenv("NOTIFY_SOCKET", path)
		var logs syncLogBuffer
		stop := startSystemdNotify(context.Background(), sdnotify.New(os.Getenv), nil, slog.New(slog.NewTextHandler(&logs, nil)))
		stop()
		if strings.Contains(logs.String(), "notification failed") {
			t.Fatalf("a delivered READY was logged as a failure: %q", logs.String())
		}
	})
}

// serve.go runServe, `err != nil` after Stopping: a failed STOPPING is logged
// during shutdown.
func TestRunServeLogsStoppingNotificationFailure(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "absent.sock"))

	var logs syncLogBuffer
	deps := newWatchdogExitDeps(shortSocketPath(t, "stopping-log"))
	baseLoad := deps.loadConfig
	deps.loadConfig = func(path string) (*config.Config, error) {
		cfg, err := baseLoad(path)
		if cfg != nil {
			cfg.Health.Watchdog.Enabled = false
		}
		return cfg, err
	}
	deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
		return slog.New(slog.NewTextHandler(&logs, nil)), nil, nil
	}
	sigReady := make(chan chan<- os.Signal, 1)
	deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) { sigReady <- c }

	done := make(chan error, 1)
	go func() { done <- runServeWithDeps(newServeCommand(), nil, deps) }()

	var sigCh chan<- os.Signal
	select {
	case sigCh = <-sigReady:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not install its signal handler")
	}
	sigCh <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runServe() = %v, want a clean shutdown", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not shut down on SIGTERM")
	}
	if !strings.Contains(logs.String(), "systemd STOPPING notification failed") {
		t.Fatalf("a failed STOPPING was not logged:\n%s", logs.String())
	}
}

// serve.go closeOTLP: a non-nil exporter is flushed within the grace window,
// and the 5s cap is a real duration rather than a zero.
func TestCloseOTLPFlushesQueuedSpans(t *testing.T) {
	collector, collected := newOTLPTestCollector(t)
	cfg := config.Defaults()
	cfg.OTLP.Endpoint = collector.URL + "/v1/traces"
	cfg.OTLP.FlushInterval = "1h"
	exporter, err := newOTLPExporter(cfg.OTLP)
	if err != nil {
		t.Fatalf("newOTLPExporter: %v", err)
	}
	now := time.Now()
	exporter.Enqueue(otlp.Span{TraceID: strings.Repeat("a", 32), SpanID: strings.Repeat("b", 16), Name: "flush-on-close", Start: now, End: now})

	(&serveRuntime{otlp: exporter}).closeOTLP(time.Minute)

	if !strings.Contains(collected.all(), "flush-on-close") {
		t.Fatalf("closeOTLP did not flush the queued span; collector saw %q", collected.all())
	}
	// A runtime with no exporter is a no-op.
	(&serveRuntime{}).closeOTLP(time.Second)
}

// rule_reachability.go reachabilityAddClosure, `pc < 0 || pc >= len(Inst)`:
// the first instruction is expanded, and a target one past the end is skipped
// instead of read.
func TestReachabilityAddClosureBounds(t *testing.T) {
	program, err := compileReachabilityProgram(`a`)
	if err != nil {
		t.Fatal(err)
	}
	newState := func() []uint64 { return make([]uint64, (len(program.Inst)+63)/64) }

	t.Run("instruction zero is expanded", func(t *testing.T) {
		state := newState()
		var budget catalogReachabilityBudget
		reachabilityAddClosure(program, state, 0, &budget)
		if !reachabilityHas(state, 0) || budget.steps == 0 {
			t.Fatalf("pc 0 not recorded: state %v, steps %d", state, budget.steps)
		}
	})
	t.Run("one past the last instruction is skipped", func(t *testing.T) {
		state := newState()
		var budget catalogReachabilityBudget
		reachabilityAddClosure(program, state, len(program.Inst), &budget)
		if budget.steps != 0 {
			t.Fatalf("an out-of-range target was counted: steps %d", budget.steps)
		}
		for _, word := range state {
			if word != 0 {
				t.Fatalf("an out-of-range target set state %v", state)
			}
		}
	})
}
