package filter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	sandboxNetworkID  = "11aa22bb33cc44dd55ee66ff00112233"
	sandbox2NetworkID = "22bb33cc44dd55ee66ff001122334455"
	appNetworkID      = "33cc44dd55ee66ff00112233445566aa"
)

// internalNetworks is a fake daemon for require_internal_networks. It resolves
// a name or an ID and reports the Internal flag, and records every lookup.
type internalNetworks struct {
	lookups []string
}

func (f *internalNetworks) inspect(_ context.Context, ref string) (NetworkInspectResult, bool, error) {
	f.lookups = append(f.lookups, ref)
	switch ref {
	case "sandbox", sandboxNetworkID:
		return NetworkInspectResult{ID: sandboxNetworkID, Name: "sandbox", Driver: "bridge", Internal: true}, true, nil
	case "sandbox2", sandbox2NetworkID:
		return NetworkInspectResult{ID: sandbox2NetworkID, Name: "sandbox2", Driver: "bridge", Internal: true}, true, nil
	case "appnet", appNetworkID:
		return NetworkInspectResult{ID: appNetworkID, Name: "appnet", Driver: "bridge"}, true, nil
	case "bridge":
		return NetworkInspectResult{Name: "bridge", Driver: "bridge"}, true, nil
	case "host":
		return NetworkInspectResult{Name: "host", Driver: "host"}, true, nil
	case "boom":
		return NetworkInspectResult{}, false, errors.New("daemon down")
	}
	return NetworkInspectResult{}, false, nil
}

func requireInternal() NetworkExposureOptions {
	return NetworkExposureOptions{RequireInternalNetworks: true}
}

func TestRequireInternalNetworksDockerCreate(t *testing.T) {
	const p = "/containers/create"
	create := func(mode, endpoints string) string {
		body := `{"Image":"alpine","HostConfig":{"NetworkMode":"` + mode + `"}`
		if endpoints != "" {
			body += `,"NetworkingConfig":{"EndpointsConfig":` + endpoints + `}`
		}
		return body + `}`
	}
	tests := []struct {
		name        string
		body        string
		wantStatus  int
		wantLookups []string
		wantReason  string
	}{
		// HostConfig.NetworkMode.
		{name: "none has no networking", body: create("none", ""), wantStatus: ok},
		{name: "host", body: create("host", ""), wantStatus: deny, wantReason: `network mode "host" is not an internal network`},
		{name: "bridge", body: create("bridge", ""), wantStatus: deny, wantReason: `network mode "bridge" is not an internal network`},
		{name: "default", body: create("default", ""), wantStatus: deny, wantReason: "default bridge"},
		{name: "empty mode, no endpoints", body: create("", ""), wantStatus: deny, wantReason: "empty NetworkMode"},
		{name: "no HostConfig at all", body: `{"Image":"alpine"}`, wantStatus: deny, wantReason: "empty NetworkMode"},
		{name: "container join", body: create("container:abc", ""), wantStatus: deny, wantReason: `"container:abc"`},
		{name: "container join, odd case", body: create("Container:abc", ""), wantStatus: deny, wantReason: "can't verify"},
		{name: "ns path", body: create("ns:/proc/1/ns/net", ""), wantStatus: deny, wantReason: "can't verify"},
		{name: "pasta", body: create("pasta", ""), wantStatus: deny, wantReason: "can't verify"},
		{name: "slirp4netns", body: create("slirp4netns", ""), wantStatus: deny, wantReason: "can't verify"},
		{name: "internal network by name", body: create("sandbox", ""), wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "internal network by ID", body: create(sandboxNetworkID, ""), wantStatus: ok, wantLookups: []string{sandboxNetworkID}},
		{name: "non-internal network", body: create("appnet", ""), wantStatus: deny, wantLookups: []string{"appnet"}, wantReason: `network "appnet" is not internal`},
		{name: "non-internal network by ID", body: create(appNetworkID, ""), wantStatus: deny, wantLookups: []string{appNetworkID}},
		{name: "reserved names match exactly, so Host is a network lookup", body: create("Host", ""), wantStatus: deny, wantLookups: []string{"Host"}, wantReason: "does not exist"},
		{name: "unknown network", body: create("missing", ""), wantStatus: deny, wantLookups: []string{"missing"}, wantReason: `network "missing" does not exist`},
		{name: "lookup error fails closed", body: create("boom", ""), wantStatus: bad, wantLookups: []string{"boom"}},
		{name: "echoed reference is escaped", body: create(`a\u0001b`, ""), wantStatus: deny, wantLookups: []string{"a\x01b"}, wantReason: `"a\x01b"`},

		// NetworkingConfig.EndpointsConfig.
		{name: "internal endpoint", body: create("sandbox", `{"sandbox":{}}`), wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "non-internal endpoint", body: create("sandbox", `{"appnet":{}}`), wantStatus: deny, wantLookups: []string{"sandbox", "appnet"}},
		{name: "empty mode is refused even with an internal endpoint", body: create("", `{"sandbox":{}}`), wantStatus: deny, wantReason: "set NetworkMode to the internal network"},
		{name: "empty mode with a non-internal endpoint", body: create("", `{"appnet":{}}`), wantStatus: deny, wantReason: "empty NetworkMode"},
		{name: "default with an internal endpoint is still the default bridge", body: create("default", `{"sandbox":{}}`), wantStatus: deny, wantReason: "default bridge"},
		{name: "mixed endpoints, one non-internal", body: create("sandbox", `{"sandbox":{},"appnet":{}}`), wantStatus: deny, wantLookups: []string{"sandbox", "appnet"}, wantReason: `network "appnet" is not internal`},
		{name: "two internal endpoints", body: create("sandbox", `{"sandbox":{},"sandbox2":{}}`), wantStatus: ok, wantLookups: []string{"sandbox", "sandbox2"}},
		{name: "none with an internal endpoint", body: create("none", `{"sandbox":{}}`), wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "each reference is resolved once", body: create("sandbox", `{"sandbox":{"NetworkID":"sandbox"}}`), wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "endpoint keyed by bridge", body: create("sandbox", `{"bridge":{}}`), wantStatus: deny, wantLookups: []string{"sandbox", "bridge"}},
		{name: "unknown endpoint network", body: create("sandbox", `{"missing":{}}`), wantStatus: deny, wantLookups: []string{"sandbox", "missing"}},
		{name: "endpoint lookup error", body: create("sandbox", `{"boom":{}}`), wantStatus: bad, wantLookups: []string{"sandbox", "boom"}},
		{name: "empty endpoint name", body: create("sandbox", `{"":{}}`), wantStatus: deny, wantReason: "empty network name"},
		{name: "endpoint config that is not an object", body: create("sandbox", `{"sandbox":7}`), wantStatus: deny, wantReason: "could not be decoded"},
		{name: "NetworkID of an internal network", body: create("sandbox", `{"sandbox":{"NetworkID":"`+sandbox2NetworkID+`"}}`), wantStatus: ok, wantLookups: []string{"sandbox", sandbox2NetworkID}},
		{name: "NetworkID of a non-internal network", body: create("sandbox", `{"sandbox":{"NetworkID":"`+appNetworkID+`"}}`), wantStatus: deny, wantLookups: []string{"sandbox", appNetworkID}},
		{name: "NetworkID that is unknown", body: create("sandbox", `{"sandbox":{"NetworkID":"missing"}}`), wantStatus: deny, wantLookups: []string{"sandbox", "missing"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			applyDocker(&opts, requireInternal(), false)
			out := runResourceGuardRequest(t, opts, http.MethodPost, p, tt.body, "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if tt.wantStatus == ok {
				if out.forwarded != 1 || out.forwardedBody != tt.body {
					t.Fatalf("forwarded = %d body %q, want one untouched forward", out.forwarded, out.forwardedBody)
				}
			} else if out.forwarded != 0 {
				t.Fatalf("forwarded = %d, want 0", out.forwarded)
			}
			if tt.wantLookups != nil || tt.wantStatus == ok {
				if !slices.Equal(fake.lookups, tt.wantLookups) {
					t.Fatalf("lookups = %v, want %v", fake.lookups, tt.wantLookups)
				}
			}
			if tt.wantStatus == deny {
				if out.meta.ReasonCode != reasonCodeNetworkNotInternal {
					t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeNetworkNotInternal)
				}
				if !strings.Contains(out.meta.Reason, tt.wantReason) {
					t.Fatalf("reason = %q, want it to contain %q", out.meta.Reason, tt.wantReason)
				}
			}
			if tt.wantStatus == bad && out.meta.ReasonCode != reasonCodeRequestBodyInspectionFailed {
				t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeRequestBodyInspectionFailed)
			}
		})
	}
}

func TestRequireInternalNetworksNoInspectorFailsClosed(t *testing.T) {
	opts := ResourceLimitGuardOptions{}
	applyDocker(&opts, requireInternal(), false)
	out := runResourceGuardRequest(t, opts, http.MethodPost, "/containers/create", `{"HostConfig":{"NetworkMode":"sandbox"}}`, "")
	if out.status != bad || out.forwarded != 0 {
		t.Fatalf("status = %d forwarded = %d, want 502 and no forward; body: %s", out.status, out.forwarded, out.body)
	}
}

// TestRequireInternalNetworksOffDoesNoLookups is the zero-cost promise: with
// the option off the guard resolves nothing, whatever the request names.
func TestRequireInternalNetworksOffDoesNoLookups(t *testing.T) {
	bodies := map[string]string{
		"/containers/create":              `{"HostConfig":{"NetworkMode":"appnet"},"NetworkingConfig":{"EndpointsConfig":{"bridge":{}}}}`,
		"/networks/appnet/connect":        `{"Container":"c"}`,
		"/libpod/containers/create":       `{"netns":{"nsmode":"bridge"},"networks":{"appnet":{}}}`,
		"/libpod/networks/appnet/connect": `{"container":"c"}`,
		"/services/create":                `{"Name":"s"}`,
		"/services/abc/update?version=1":  `{"Name":"s"}`,
		"/libpod/pods/create":             `{"name":"p","netns":{"nsmode":"bridge"}}`,
		"/libpod/containers/abc/restore":  ``,
		"/libpod/quadlets":                ``,
	}
	for path, body := range bodies {
		t.Run(path, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			out := runResourceGuardRequest(t, opts, http.MethodPost, path, body, "")
			if out.status != ok || out.forwarded != 1 {
				t.Fatalf("status = %d forwarded = %d, want a plain forward; body: %s", out.status, out.forwarded, out.body)
			}
			if len(fake.lookups) != 0 {
				t.Fatalf("lookups = %v, want none", fake.lookups)
			}
		})
	}
}

func TestRequireInternalNetworksConnect(t *testing.T) {
	type source struct {
		name  string
		apply func(*ResourceLimitGuardOptions)
	}
	sources := []source{
		{"container_create option", func(o *ResourceLimitGuardOptions) { applyDocker(o, requireInternal(), false) }},
		{"network option", func(o *ResourceLimitGuardOptions) { o.Network.RequireInternalNetworks = true }},
	}
	tests := []struct {
		name        string
		path        string
		body        string
		wantStatus  int
		wantLookups []string
	}{
		{name: "internal network", path: "/networks/sandbox/connect", body: `{"Container":"c"}`, wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "internal network by ID with a version prefix", path: "/v1.45/networks/" + sandboxNetworkID + "/connect", body: `{"Container":"c"}`, wantStatus: ok, wantLookups: []string{sandboxNetworkID}},
		{name: "empty body", path: "/networks/sandbox/connect", body: ``, wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "non-internal network", path: "/networks/appnet/connect", body: `{"Container":"c"}`, wantStatus: deny, wantLookups: []string{"appnet"}},
		{name: "the default bridge", path: "/networks/bridge/connect", body: `{"Container":"c"}`, wantStatus: deny, wantLookups: []string{"bridge"}},
		{name: "the host network", path: "/networks/host/connect", body: `{"Container":"c"}`, wantStatus: deny, wantLookups: []string{"host"}},
		{name: "unknown network", path: "/networks/missing/connect", body: `{"Container":"c"}`, wantStatus: deny, wantLookups: []string{"missing"}},
		{name: "lookup error", path: "/networks/boom/connect", body: `{"Container":"c"}`, wantStatus: bad, wantLookups: []string{"boom"}},
		{name: "NetworkID of a non-internal network", path: "/networks/sandbox/connect", body: `{"Container":"c","EndpointConfig":{"NetworkID":"` + appNetworkID + `"}}`, wantStatus: deny, wantLookups: []string{"sandbox", appNetworkID}},
		{name: "NetworkID of an internal network", path: "/networks/sandbox/connect", body: `{"Container":"c","EndpointConfig":{"NetworkID":"` + sandbox2NetworkID + `"}}`, wantStatus: ok, wantLookups: []string{"sandbox", sandbox2NetworkID}},
		{name: "undecodable body", path: "/networks/sandbox/connect", body: `{"Container":`, wantStatus: deny},
	}
	for _, src := range sources {
		for _, tt := range tests {
			t.Run(src.name+"/"+tt.name, func(t *testing.T) {
				fake := &internalNetworks{}
				opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
				src.apply(&opts)
				out := runResourceGuardRequest(t, opts, http.MethodPost, tt.path, tt.body, "")
				if out.status != tt.wantStatus {
					t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
				}
				if tt.wantStatus == ok && (out.forwarded != 1 || out.forwardedBody != tt.body) {
					t.Fatalf("forwarded = %d body %q, want one untouched forward", out.forwarded, out.forwardedBody)
				}
				if tt.wantStatus != ok && out.forwarded != 0 {
					t.Fatalf("forwarded = %d, want 0", out.forwarded)
				}
				if tt.wantLookups != nil && !slices.Equal(fake.lookups, tt.wantLookups) {
					t.Fatalf("lookups = %v, want %v", fake.lookups, tt.wantLookups)
				}
				if tt.wantStatus == deny && tt.wantLookups != nil && out.meta.ReasonCode != reasonCodeNetworkNotInternal {
					t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeNetworkNotInternal)
				}
			})
		}
	}
}

// TestRequireInternalNetworksRefusesUncoveredRoutes pins the documented gap:
// the option doesn't cover the libpod connect, pod and kube routes, so they
// are refused while it is set instead of being left as a way around it.
func TestRequireInternalNetworksRefusesUncoveredRoutes(t *testing.T) {
	routes := []struct {
		name string
		path string
		body string
	}{
		{"libpod network connect", "/libpod/networks/sandbox/connect", `{"container":"c"}`},
		{"libpod pod create", "/libpod/pods/create", `{"name":"p","netns":{"nsmode":"none"}}`},
		{"libpod play kube", "/libpod/play/kube", `apiVersion: v1`},
		{"libpod kube play alias", "/libpod/kube/play", `apiVersion: v1`},
		{"libpod restore", "/libpod/containers/abc/restore", ``},
		{"libpod quadlet install", "/libpod/quadlets", ``},
		{"service create", "/services/create", `{"TaskTemplate":{"Networks":[{"Target":"sandbox"}]}}`},
		{"service update", "/services/abc/update?version=1", `{"TaskTemplate":{"Networks":[{"Target":"sandbox"}]}}`},
	}
	sources := []struct {
		name  string
		apply func(*ResourceLimitGuardOptions)
	}{
		{"container_create option", func(o *ResourceLimitGuardOptions) { applyDocker(o, requireInternal(), false) }},
		{"network option", func(o *ResourceLimitGuardOptions) { o.Network.RequireInternalNetworks = true }},
	}
	for _, src := range sources {
		for _, route := range routes {
			t.Run(src.name+"/"+route.name, func(t *testing.T) {
				fake := &internalNetworks{}
				opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
				src.apply(&opts)
				out := runResourceGuardRequest(t, opts, http.MethodPost, route.path, route.body, "")
				if out.status != deny || out.forwarded != 0 {
					t.Fatalf("status = %d forwarded = %d, want 403 and no forward; body: %s", out.status, out.forwarded, out.body)
				}
				if out.meta.ReasonCode != reasonCodeNetworkNotInternal || !strings.Contains(out.meta.Reason, "require_internal_networks does not cover this route") {
					t.Fatalf("reason = %q/%q, want %q saying the option doesn't cover the route", out.meta.ReasonCode, out.meta.Reason, reasonCodeNetworkNotInternal)
				}
				if len(fake.lookups) != 0 {
					t.Fatalf("lookups = %v, want none", fake.lookups)
				}
			})
		}
	}
	t.Run("warn passes the refusal through", func(t *testing.T) {
		opts := ResourceLimitGuardOptions{}
		applyDocker(&opts, requireInternal(), false)
		out := runResourceGuardRequest(t, opts, http.MethodPost, "/libpod/quadlets", ``, "warn")
		if out.status != ok || out.forwarded != 1 {
			t.Fatalf("status = %d forwarded = %d, want one pass-through", out.status, out.forwarded)
		}
		if out.meta.Decision != logging.DecisionWouldDeny || out.meta.ReasonCode != reasonCodeNetworkNotInternal {
			t.Fatalf("decision/reason code = %q/%q, want would_deny/%q", out.meta.Decision, out.meta.ReasonCode, reasonCodeNetworkNotInternal)
		}
	})
}

// TestRequireInternalNetworksNetworkOptionChecksCreate pins that
// network.require_internal_networks alone also holds a Docker create, so the
// two spellings turn on the same pair of checks.
func TestRequireInternalNetworksNetworkOptionChecksCreate(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantStatus  int
		wantLookups []string
	}{
		{"internal network", `{"HostConfig":{"NetworkMode":"sandbox"}}`, ok, []string{"sandbox"}},
		{"non-internal network", `{"HostConfig":{"NetworkMode":"appnet"}}`, deny, []string{"appnet"}},
		{"default bridge", `{"HostConfig":{"NetworkMode":"bridge"}}`, deny, nil},
		{"empty mode with an internal endpoint", `{"NetworkingConfig":{"EndpointsConfig":{"sandbox":{}}}}`, deny, nil},
		{"non-internal endpoint", `{"HostConfig":{"NetworkMode":"sandbox"},"NetworkingConfig":{"EndpointsConfig":{"appnet":{}}}}`, deny, []string{"sandbox", "appnet"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			opts.Network.RequireInternalNetworks = true
			out := runResourceGuardRequest(t, opts, http.MethodPost, "/containers/create", tt.body, "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if !slices.Equal(fake.lookups, tt.wantLookups) {
				t.Fatalf("lookups = %v, want %v", fake.lookups, tt.wantLookups)
			}
		})
	}
}

// TestRequireInternalNetworksRolloutModes holds the gate to the same warn and
// audit pass-through the other guard denials get, while a failed lookup stays
// a 502.
func TestRequireInternalNetworksRolloutModes(t *testing.T) {
	for _, mode := range []string{"warn", "audit"} {
		t.Run(mode+"/policy denial passes through", func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			applyDocker(&opts, requireInternal(), false)
			body := `{"HostConfig":{"NetworkMode":"appnet"}}`
			out := runResourceGuardRequest(t, opts, http.MethodPost, "/containers/create", body, mode)
			if out.status != ok || out.forwarded != 1 || out.forwardedBody != body {
				t.Fatalf("status = %d forwarded = %d body %q, want one untouched pass-through", out.status, out.forwarded, out.forwardedBody)
			}
			if out.meta.Decision != logging.DecisionWouldDeny || out.meta.ReasonCode != reasonCodeNetworkNotInternal {
				t.Fatalf("decision/reason code = %q/%q, want would_deny/%q", out.meta.Decision, out.meta.ReasonCode, reasonCodeNetworkNotInternal)
			}
		})
		t.Run(mode+"/lookup error stays a 502", func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			applyDocker(&opts, requireInternal(), false)
			out := runResourceGuardRequest(t, opts, http.MethodPost, "/containers/create", `{"HostConfig":{"NetworkMode":"boom"}}`, mode)
			if out.status != bad || out.forwarded != 0 {
				t.Fatalf("status = %d forwarded = %d, want 502 and no forward", out.status, out.forwarded)
			}
		})
	}
}

func TestRequireInternalNetworksComposesWithAllowedNetworks(t *testing.T) {
	// "appnet" is listed but not internal, "sandbox" is internal but not
	// listed: each gate refuses what it owns.
	opts := NetworkExposureOptions{RequireInternalNetworks: true, AllowedNetworks: []string{"appnet"}}
	tests := []struct {
		name string
		body string
	}{
		{"listed but not internal", `{"HostConfig":{"NetworkMode":"appnet"}}`},
		{"internal but not listed", `{"HostConfig":{"NetworkMode":"sandbox"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &internalNetworks{}
			guard := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			applyDocker(&guard, opts, false)
			out := runResourceGuardRequest(t, guard, http.MethodPost, "/containers/create", tt.body, "")
			if out.status != deny || out.forwarded != 0 {
				t.Fatalf("status = %d forwarded = %d, want 403 and no forward; body: %s", out.status, out.forwarded, out.body)
			}
		})
	}
}

func TestNetworkInspectResultDecodesInternal(t *testing.T) {
	for _, tt := range []struct {
		body string
		want bool
	}{
		{`{"Id":"x","Name":"n","Driver":"bridge","Internal":true}`, true},
		{`{"Id":"x","Name":"n","Driver":"bridge","Internal":false}`, false},
		{`{"Id":"x","Name":"n","Driver":"bridge"}`, false},
	} {
		inspect := NewDockerNetworkInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tt.body)), Header: http.Header{}}, nil
		}))
		got, found, err := inspect(t.Context(), "n")
		if err != nil || !found {
			t.Fatalf("inspect(%s) = %v found=%v err=%v", tt.body, got, found, err)
		}
		if got.Internal != tt.want {
			t.Fatalf("Internal = %v for %s, want %v", got.Internal, tt.body, tt.want)
		}
	}
}

// TestRequireInternalNetworksLibpodCreate holds a libpod container create to
// the same rule the Docker create has: every network it joins is resolved and
// has to be internal.
func TestRequireInternalNetworksLibpodCreate(t *testing.T) {
	const p = "/libpod/containers/create"
	tests := []struct {
		name        string
		body        string
		wantStatus  int
		wantLookups []string
		wantReason  string
	}{
		{name: "none has no networking", body: `{"image":"alpine","netns":{"nsmode":"none"}}`, wantStatus: ok},
		{name: "internal network", body: `{"image":"alpine","netns":{"nsmode":"bridge"},"Networks":{"sandbox":{}}}`, wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "internal network, no netns", body: `{"image":"alpine","Networks":{"sandbox":{}}}`, wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "two internal networks", body: `{"image":"alpine","Networks":{"sandbox":{},"sandbox2":{}}}`, wantStatus: ok, wantLookups: []string{"sandbox", "sandbox2"}},
		{name: "cni_networks entry alone", body: `{"image":"alpine","cni_networks":["sandbox"]}`, wantStatus: deny, wantReason: "cni_networks is a legacy field"},
		{name: "cni_networks beside an internal Networks entry", body: `{"image":"alpine","Networks":{"sandbox":{}},"cni_networks":["sandbox"]}`, wantStatus: deny, wantReason: "cni_networks is a legacy field"},
		{name: "Networks key default is refused even when internal", body: `{"image":"alpine","Networks":{"default":{}}}`, wantStatus: deny, wantReason: `the Networks key "default"`},
		{name: "non-internal network", body: `{"image":"alpine","Networks":{"appnet":{}}}`, wantStatus: deny, wantLookups: []string{"appnet"}, wantReason: `network "appnet" is not internal`},
		{name: "one of two is non-internal", body: `{"image":"alpine","Networks":{"sandbox":{},"appnet":{}}}`, wantStatus: deny, wantReason: `network "appnet" is not internal`},
		{name: "non-internal cni_networks entry", body: `{"image":"alpine","Networks":{"sandbox":{}},"cni_networks":["appnet"]}`, wantStatus: deny, wantReason: "cni_networks is a legacy field"},
		{name: "unknown network", body: `{"image":"alpine","Networks":{"missing":{}}}`, wantStatus: deny, wantLookups: []string{"missing"}, wantReason: `network "missing" does not exist`},
		{name: "lookup error fails closed", body: `{"image":"alpine","Networks":{"boom":{}}}`, wantStatus: bad, wantLookups: []string{"boom"}},
		{name: "no networks joins the default network", body: `{"image":"alpine"}`, wantStatus: deny, wantReason: "default network"},
		{name: "empty netns object joins the default network", body: `{"image":"alpine","netns":{}}`, wantStatus: deny, wantReason: "default network"},
		{name: "empty network name", body: `{"image":"alpine","Networks":{"":{}}}`, wantStatus: deny, wantReason: "empty"},
		{name: "host", body: `{"image":"alpine","netns":{"nsmode":"host"}}`, wantStatus: deny, wantReason: `network mode "host"`},
		{name: "ns path", body: `{"image":"alpine","netns":{"nsmode":"path","value":"/proc/1/ns/net"}}`, wantStatus: deny, wantReason: "can't verify"},
		{name: "container join", body: `{"image":"alpine","netns":{"nsmode":"container","value":"abc"}}`, wantStatus: deny, wantReason: "can't verify"},
		{name: "pasta", body: `{"image":"alpine","netns":{"nsmode":"pasta"}}`, wantStatus: deny, wantReason: "can't verify"},
		{name: "another spelling of none is refused", body: `{"image":"alpine","netns":{"nsmode":"None"}}`, wantStatus: deny, wantReason: "can't verify"},
		{name: "pod join", body: `{"image":"alpine","pod":"p","Networks":{"sandbox":{}}}`, wantStatus: deny, wantReason: "pod's network namespace"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			applyDocker(&opts, requireInternal(), false)
			out := runResourceGuardRequest(t, opts, http.MethodPost, p, tt.body, "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if tt.wantStatus == ok {
				if out.forwarded != 1 || out.forwardedBody != tt.body {
					t.Fatalf("forwarded = %d body %q, want one untouched forward", out.forwarded, out.forwardedBody)
				}
			} else if out.forwarded != 0 {
				t.Fatalf("forwarded = %d, want 0", out.forwarded)
			}
			if tt.wantLookups != nil || tt.wantStatus == ok {
				if !slices.Equal(fake.lookups, tt.wantLookups) {
					t.Fatalf("lookups = %v, want %v", fake.lookups, tt.wantLookups)
				}
			}
			if tt.wantStatus == deny {
				if out.meta.ReasonCode != reasonCodeNetworkNotInternal {
					t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeNetworkNotInternal)
				}
				if !strings.Contains(out.meta.Reason, tt.wantReason) {
					t.Fatalf("reason = %q, want it to contain %q", out.meta.Reason, tt.wantReason)
				}
			}
			if tt.wantStatus == bad && out.meta.ReasonCode != reasonCodeRequestBodyInspectionFailed {
				t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeRequestBodyInspectionFailed)
			}
		})
	}
	t.Run("network option alone checks it too", func(t *testing.T) {
		fake := &internalNetworks{}
		opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
		opts.Network.RequireInternalNetworks = true
		out := runResourceGuardRequest(t, opts, http.MethodPost, p, `{"image":"alpine","Networks":{"appnet":{}}}`, "")
		if out.status != deny || out.forwarded != 0 {
			t.Fatalf("status = %d forwarded = %d, want 403 and no forward", out.status, out.forwarded)
		}
	})
	t.Run("no inspector fails closed", func(t *testing.T) {
		opts := ResourceLimitGuardOptions{}
		applyDocker(&opts, requireInternal(), false)
		out := runResourceGuardRequest(t, opts, http.MethodPost, p, `{"image":"alpine","Networks":{"sandbox":{}}}`, "")
		if out.status != bad || out.forwarded != 0 {
			t.Fatalf("status = %d forwarded = %d, want 502 and no forward", out.status, out.forwarded)
		}
	})
}
