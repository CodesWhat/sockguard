package cmd

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

// credentialStreamFront serves the reload fixture's swappable handler the way a
// unix listener would, over an upstream that holds follow logs open.
type credentialStreamFront struct {
	fixture *reloadCoordinatorFixture
	server  *httptest.Server
	base    config.Config
}

func newCredentialStreamFront(t *testing.T) *credentialStreamFront {
	t.Helper()
	socketPath := shortSocketPath(t, "cred-stream")
	_ = os.Remove(socketPath)
	startUnixHTTPUpstream(t, socketPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))

	base := config.Defaults()
	base.Health.Enabled = false
	base.Upstream.Socket = socketPath
	base.InsecureAllowReadExfiltration = true
	base.Listen = config.ListenConfig{Socket: "/run/hc-stream.sock", SocketMode: config.HardenedListenSocketMode}
	base.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/containers/**"}, Action: "allow"}}
	base.Clients.Profiles = []config.ClientProfileConfig{{Name: "ci", Rules: base.Rules}, {Name: "ops", Rules: base.Rules}}

	f := &credentialStreamFront{fixture: newReloadCoordinatorFixture(t, &base), base: base}
	f.fixture.coordinator.deps.validateRules = validateAndCompileRules
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity := inbound.Identity{Name: "default", Role: inbound.RoleMain, Network: inbound.NetworkUnix}
		f.fixture.swappable.ServeHTTP(w, r.WithContext(inbound.WithIdentity(r.Context(), identity)))
	}))
	f.server.Client().Timeout = 10 * time.Second
	t.Cleanup(func() {
		f.server.CloseClientConnections()
		f.server.Close()
		f.fixture.coordinator.stop()
	})
	return f
}

func (f *credentialStreamFront) config(endStreams bool, entries ...config.ClientHeaderCredentialProfileConfig) *config.Config {
	cfg := f.base
	cfg.Clients.EndStreamsWithCredential = endStreams
	cfg.Clients.HeaderCredentialProfiles = entries
	return &cfg
}

// apply reloads to cfg and requires the given result.
func (f *credentialStreamFront) apply(t *testing.T, cfg *config.Config, result string) {
	t.Helper()
	before, _ := f.fixture.reloadCount(result)
	f.fixture.loadCfg = cfg
	f.fixture.coordinator.reload()
	if after, _ := f.fixture.reloadCount(result); after != before+1 {
		t.Fatalf("reload result was not %q; log: %s", result, f.fixture.logBuf)
	}
}

// reload applies a config with the setting on.
func (f *credentialStreamFront) reload(t *testing.T, entries ...config.ClientHeaderCredentialProfileConfig) {
	t.Helper()
	f.apply(t, f.config(true, entries...), "ok")
}

func (f *credentialStreamFront) states() int {
	return f.fixture.coordinator.runtime.credentialStreams.Len()
}

func wantEnded(t *testing.T, stream <-chan error) {
	t.Helper()
	select {
	case err := <-stream:
		if err == nil {
			t.Fatal("the stream ended cleanly, want a cut stream")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the stream is still open")
	}
}

func wantOpen(t *testing.T, stream <-chan error) {
	t.Helper()
	select {
	case err := <-stream:
		t.Fatalf("the stream ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
}

// waitForNoWatchers fails unless every stream watcher goroutine exits.
func waitForNoWatchers(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	deadline := time.Now().Add(3 * time.Second)
	for strings.Contains(string(buf[:runtime.Stack(buf, true)]), "credentialstream.(*Stream).Watch") {
		if time.Now().After(deadline) {
			t.Fatal("a stream watcher goroutine is still running")
		}
		time.Sleep(time.Millisecond)
	}
}

// follow opens a follow-logs stream and returns a channel that gets the read
// error when it ends.
func (f *credentialStreamFront) follow(t *testing.T, wire string) <-chan error {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.server.URL+"/containers/abc/logs?follow=1&stdout=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(headercredential.HeaderName, wire)
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	reader := bufio.NewReader(resp.Body)
	if line, err := reader.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("status %d, first line = %q, %v", resp.StatusCode, line, err)
	}
	ended := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(reader)
		ended <- err
	}()
	return ended
}

func TestReloadRemovingACredentialEndsItsStreams(t *testing.T) {
	gone := newHeaderCredential(t, "gone")
	kept := newHeaderCredential(t, "kept")
	f := newCredentialStreamFront(t)

	f.reload(t, headerCredentialAssignments("ci", gone, kept))
	goneStream, keptStream := f.follow(t, gone.Wire()), f.follow(t, kept.Wire())

	f.reload(t, headerCredentialAssignments("ci", kept))
	wantEnded(t, goneStream)
	wantOpen(t, keptStream)
	if got := f.states(); got != 1 {
		t.Errorf("states = %d after the removal, want 1", got)
	}
	metrics := scrapeMetrics(t, f.fixture.registry)
	if want := `sockguard_client_credential_ended_streams_total{credential_id="gone",profile="ci",reason="removed"} 1`; !strings.Contains(metrics, want) {
		t.Errorf("missing %q in:\n%s", want, grepLines(metrics, "ended_streams"))
	}
}

func TestReloadChangingACredential(t *testing.T) {
	cred := newHeaderCredential(t, "team-a")
	rotated := newHeaderCredential(t, "team-a")
	entry := func(profile string, c headercredential.Credential, expires time.Time) config.ClientHeaderCredentialProfileConfig {
		e := headerCredentialAssignments(profile, c)
		if !expires.IsZero() {
			e.Credentials[0].Expires = expires.UTC().Format(time.RFC3339)
		}
		return e
	}
	later := time.Now().Add(time.Hour)
	for _, tt := range []struct {
		name          string
		before, after config.ClientHeaderCredentialProfileConfig
		ends          bool
	}{
		{name: "digest changed under the same id", before: entry("ci", cred, time.Time{}), after: entry("ci", rotated, time.Time{}), ends: true},
		{name: "moved to another profile", before: entry("ci", cred, time.Time{}), after: entry("ops", cred, time.Time{}), ends: true},
		{name: "expiry set in the past", before: entry("ci", cred, time.Time{}), after: entry("ci", cred, time.Now().Add(-time.Hour)), ends: true},
		{name: "expiry shortened to the past", before: entry("ci", cred, later), after: entry("ci", cred, time.Now().Add(-time.Hour)), ends: true},
		{name: "expiry extended", before: entry("ci", cred, later), after: entry("ci", cred, later.Add(time.Hour))},
		{name: "expiry dropped", before: entry("ci", cred, later), after: entry("ci", cred, time.Time{})},
		{name: "unchanged", before: entry("ci", cred, time.Time{}), after: entry("ci", cred, time.Time{})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newCredentialStreamFront(t)
			f.reload(t, tt.before)
			stream := f.follow(t, cred.Wire())
			f.reload(t, tt.after)
			if tt.ends {
				wantEnded(t, stream)
			} else {
				wantOpen(t, stream)
			}
		})
	}
}

func TestRejectedReloadLeavesStreamsAlone(t *testing.T) {
	cred := newHeaderCredential(t, "team-a")
	f := newCredentialStreamFront(t)
	f.reload(t, headerCredentialAssignments("ci", cred))
	stream := f.follow(t, cred.Wire())

	rejected := f.config(true, headerCredentialAssignments("ci", newHeaderCredential(t, "other")))
	rejected.Upstream.Socket = "/run/elsewhere.sock"
	for range 5 {
		f.apply(t, rejected, "reject_immutable")
	}
	wantOpen(t, stream)
	if got := f.states(); got != 1 {
		t.Errorf("states = %d after rejected reloads, want 1", got)
	}
}

func TestReAddingACredentialDoesNotReviveItsStreams(t *testing.T) {
	cred := newHeaderCredential(t, "team-a")
	f := newCredentialStreamFront(t)
	f.reload(t, headerCredentialAssignments("ci", cred))
	first := f.follow(t, cred.Wire())
	f.reload(t)
	wantEnded(t, first)

	f.reload(t, headerCredentialAssignments("ci", cred))
	wantOpen(t, f.follow(t, cred.Wire()))
	for range 5 {
		f.reload(t, headerCredentialAssignments("ci", cred))
	}
	if got := f.states(); got != 1 {
		t.Errorf("states = %d, want 1", got)
	}
}

// A stream keeps the setting it opened with. Not parallel: it looks at every
// goroutine.
func TestReloadedStreamSettingAppliesToNewStreams(t *testing.T) {
	cred := newHeaderCredential(t, "team-a")
	entry := headerCredentialAssignments("ci", cred)
	f := newCredentialStreamFront(t)

	f.apply(t, f.config(false, entry), "ok")
	openedOff := f.follow(t, cred.Wire())
	if got := f.states(); got != 0 {
		t.Fatalf("states = %d with the setting off, want 0", got)
	}
	f.apply(t, f.config(true, entry), "ok")
	openedOn := f.follow(t, cred.Wire())
	f.apply(t, f.config(false, entry), "ok")
	openedOffAgain := f.follow(t, cred.Wire())

	f.apply(t, f.config(false), "ok")
	wantEnded(t, openedOn)
	wantOpen(t, openedOff)
	wantOpen(t, openedOffAgain)
	if got := f.states(); got != 0 {
		t.Errorf("states = %d with every credential removed, want 0", got)
	}
	waitForNoWatchers(t)
}
