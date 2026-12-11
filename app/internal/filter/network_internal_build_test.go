package filter

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// TestRequireInternalNetworksBuild holds POST /build to the option through its
// networkmode query parameter, from either spelling of the option.
func TestRequireInternalNetworksBuild(t *testing.T) {
	tests := []struct {
		name        string
		target      string
		wantStatus  int
		wantLookups []string
		wantReason  string
	}{
		{name: "none passes", target: "/build?networkmode=none", wantStatus: ok},
		{name: "absent means default", target: "/build", wantStatus: deny, wantReason: "networkmode=none"},
		{name: "empty means default", target: "/build?networkmode=", wantStatus: deny, wantReason: "networkmode=none"},
		{name: "default", target: "/build?networkmode=default", wantStatus: deny, wantReason: "default bridge"},
		{name: "bridge", target: "/build?networkmode=bridge", wantStatus: deny, wantReason: `network mode "bridge" is not an internal network`},
		{name: "host", target: "/build?networkmode=host", wantStatus: deny, wantReason: `network mode "host" is not an internal network`},
		{name: "container join", target: "/build?networkmode=container:abc", wantStatus: deny, wantReason: "can't verify"},
		{name: "container join, odd case", target: "/build?networkmode=Container:abc", wantStatus: deny, wantReason: "can't verify"},
		{name: "ns path", target: "/build?networkmode=ns:/proc/1/ns/net", wantStatus: deny, wantReason: "can't verify"},
		{name: "pasta", target: "/build?networkmode=pasta", wantStatus: deny, wantReason: "can't verify"},
		{name: "slirp4netns", target: "/build?networkmode=slirp4netns", wantStatus: deny, wantReason: "can't verify"},
		{name: "reserved names match exactly, so Host is a network lookup", target: "/build?networkmode=Host", wantStatus: deny, wantLookups: []string{"Host"}, wantReason: "does not exist"},
		{name: "internal network by name", target: "/build?networkmode=sandbox", wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "internal network by ID", target: "/build?networkmode=" + sandboxNetworkID, wantStatus: ok, wantLookups: []string{sandboxNetworkID}},
		{name: "internal network with a version prefix", target: "/v1.45/build?t=img&networkmode=sandbox", wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "non-internal network", target: "/build?networkmode=appnet", wantStatus: deny, wantLookups: []string{"appnet"}, wantReason: `network "appnet" is not internal`},
		{name: "unknown network is a 403", target: "/build?networkmode=missing", wantStatus: deny, wantLookups: []string{"missing"}, wantReason: `network "missing" does not exist`},
		{name: "lookup error fails closed", target: "/build?networkmode=boom", wantStatus: bad, wantLookups: []string{"boom"}},
		{name: "echoed reference is escaped", target: "/build?networkmode=a%01b", wantStatus: deny, wantLookups: []string{"a\x01b"}, wantReason: `"a\x01b"`},
		{name: "repeated networkmode can't pick the safe copy", target: "/build?networkmode=none&networkmode=host", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "repeated networkmode, host first", target: "/build?networkmode=host&networkmode=none", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "repeated networkmode, both none", target: "/build?networkmode=none&networkmode=none", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "repeated internal network never reaches a lookup", target: "/build?networkmode=sandbox&networkmode=sandbox", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "other letter case is ambiguous", target: "/build?NetworkMode=none", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "a second spelling is ambiguous", target: "/build?networkmode=none&NETWORKMODE=host", wantStatus: deny, wantReason: "ambiguous networkmode"},
	}
	sources := []struct {
		name  string
		apply func(*ResourceLimitGuardOptions)
	}{
		{"container_create option", func(o *ResourceLimitGuardOptions) { applyDocker(o, requireInternal(), false) }},
		{"network option", func(o *ResourceLimitGuardOptions) { o.Network.RequireInternalNetworks = true }},
	}
	for _, src := range sources {
		for _, tt := range tests {
			t.Run(src.name+"/"+tt.name, func(t *testing.T) {
				fake := &internalNetworks{}
				opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
				src.apply(&opts)
				out := runResourceGuardRequest(t, opts, http.MethodPost, tt.target, "", "")
				if out.status != tt.wantStatus {
					t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
				}
				if tt.wantStatus == ok && out.forwarded != 1 {
					t.Fatalf("forwarded = %d, want 1", out.forwarded)
				}
				if tt.wantStatus != ok && out.forwarded != 0 {
					t.Fatalf("forwarded = %d, want 0", out.forwarded)
				}
				if !slices.Equal(fake.lookups, tt.wantLookups) {
					t.Fatalf("lookups = %v, want %v", fake.lookups, tt.wantLookups)
				}
				if tt.wantStatus == deny {
					if out.meta.ReasonCode != reasonCodeNetworkNotInternal {
						t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeNetworkNotInternal)
					}
					if !strings.Contains(out.meta.Reason, tt.wantReason) || !strings.HasPrefix(out.meta.Reason, "build denied: ") {
						t.Fatalf("reason = %q, want a build denial containing %q", out.meta.Reason, tt.wantReason)
					}
				}
				if tt.wantStatus == bad && out.meta.ReasonCode != reasonCodeRequestBodyInspectionFailed {
					t.Fatalf("reason code = %q, want %q", out.meta.ReasonCode, reasonCodeRequestBodyInspectionFailed)
				}
			})
		}
	}
}

func TestRequireInternalNetworksBuildNoInspectorFailsClosed(t *testing.T) {
	opts := ResourceLimitGuardOptions{}
	opts.Network.RequireInternalNetworks = true
	out := runResourceGuardRequest(t, opts, http.MethodPost, "/build?networkmode=sandbox", "", "")
	if out.status != bad || out.forwarded != 0 {
		t.Fatalf("status = %d forwarded = %d, want 502 and no forward; body: %s", out.status, out.forwarded, out.body)
	}
}

// TestRequireInternalNetworksBuildOffDoesNoLookups is the zero-cost promise
// for builds: with the option off nothing is resolved or refused, whatever
// networkmode says.
func TestRequireInternalNetworksBuildOffDoesNoLookups(t *testing.T) {
	for _, target := range []string{"/build", "/build?networkmode=appnet", "/build?networkmode=host", "/build?networkmode=none&networkmode=host", "/libpod/build", "/libpod/local/build"} {
		t.Run(target, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			out := runResourceGuardRequest(t, opts, http.MethodPost, target, "", "")
			if out.status != ok || out.forwarded != 1 {
				t.Fatalf("status = %d forwarded = %d, want a plain forward; body: %s", out.status, out.forwarded, out.body)
			}
			if len(fake.lookups) != 0 {
				t.Fatalf("lookups = %v, want none", fake.lookups)
			}
		})
	}
}

// TestRequireInternalNetworksRefusesLibpodBuild pins the libpod build routes:
// the option has no Podman network check, so both are refused outright while
// it is set, whatever networkmode says.
func TestRequireInternalNetworksRefusesLibpodBuild(t *testing.T) {
	for _, target := range []string{
		"/libpod/build",
		"/libpod/build?networkmode=none",
		"/libpod/build?networkmode=sandbox",
		"/v5.0.0/libpod/build?networkmode=none",
		"/libpod/local/build?networkmode=none&localcontextdir=/src",
	} {
		t.Run(target, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			opts.Network.RequireInternalNetworks = true
			out := runResourceGuardRequest(t, opts, http.MethodPost, target, "", "")
			if out.status != deny || out.forwarded != 0 {
				t.Fatalf("status = %d forwarded = %d, want 403 and no forward; body: %s", out.status, out.forwarded, out.body)
			}
			if out.meta.ReasonCode != reasonCodeNetworkNotInternal || !strings.Contains(out.meta.Reason, "libpod build denied: require_internal_networks does not cover this route") {
				t.Fatalf("reason = %q/%q, want the libpod build refusal", out.meta.ReasonCode, out.meta.Reason)
			}
			if len(fake.lookups) != 0 {
				t.Fatalf("lookups = %v, want none", fake.lookups)
			}
		})
	}
}

func TestRequireInternalNetworksBuildRolloutModes(t *testing.T) {
	for _, mode := range []string{"warn", "audit"} {
		t.Run(mode+"/policy denial passes through", func(t *testing.T) {
			opts := ResourceLimitGuardOptions{InspectNetwork: (&internalNetworks{}).inspect}
			opts.Network.RequireInternalNetworks = true
			out := runResourceGuardRequest(t, opts, http.MethodPost, "/build", "", mode)
			if out.status != ok || out.forwarded != 1 {
				t.Fatalf("status = %d forwarded = %d, want one pass-through", out.status, out.forwarded)
			}
			if out.meta.Decision != logging.DecisionWouldDeny || out.meta.ReasonCode != reasonCodeNetworkNotInternal {
				t.Fatalf("decision/reason code = %q/%q, want would_deny/%q", out.meta.Decision, out.meta.ReasonCode, reasonCodeNetworkNotInternal)
			}
		})
		t.Run(mode+"/failed lookup stays a 502", func(t *testing.T) {
			opts := ResourceLimitGuardOptions{InspectNetwork: (&internalNetworks{}).inspect}
			opts.Network.RequireInternalNetworks = true
			out := runResourceGuardRequest(t, opts, http.MethodPost, "/build?networkmode=boom", "", mode)
			if out.status != bad || out.forwarded != 0 {
				t.Fatalf("status = %d forwarded = %d, want 502 and no forward", out.status, out.forwarded)
			}
		})
	}
}

// TestBuildNetworkModeHeldToCreateGates holds POST /build's networkmode to the
// same allowed_networks and restrict_namespace_sharing gates a container create
// answers to, since a classic build's RUN steps run with that network mode.
func TestBuildNetworkModeHeldToCreateGates(t *testing.T) {
	tests := []struct {
		name        string
		apply       func(*ResourceLimitGuardOptions)
		target      string
		wantStatus  int
		wantLookups []string
		wantReason  string
	}{
		{name: "allowlisted network passes", apply: allowNets("sandbox"), target: "/build?networkmode=sandbox", wantStatus: ok, wantLookups: []string{"sandbox"}},
		{name: "allowlisted network by ID passes", apply: allowNets("sandbox"), target: "/build?networkmode=" + sandboxNetworkID, wantStatus: ok, wantLookups: []string{sandboxNetworkID}},
		{name: "none passes", apply: allowNets("sandbox"), target: "/build?networkmode=none", wantStatus: ok},
		{name: "network outside the allowlist", apply: allowNets("sandbox"), target: "/build?networkmode=appnet", wantStatus: deny, wantLookups: []string{"appnet"}, wantReason: `network "appnet" is not in allowed_networks`},
		{name: "network ID outside the allowlist", apply: allowNets("sandbox"), target: "/build?networkmode=" + appNetworkID, wantStatus: deny, wantLookups: []string{appNetworkID}, wantReason: "is not in allowed_networks"},
		{name: "omitted mode is the default bridge", apply: allowNets("sandbox"), target: "/build", wantStatus: deny, wantLookups: []string{"bridge"}, wantReason: `network "bridge" is not in allowed_networks`},
		{name: "default bridge allowlisted", apply: allowNets("bridge"), target: "/build", wantStatus: ok, wantLookups: []string{"bridge"}},
		{name: "container join under allowed_networks", apply: allowNets("sandbox"), target: "/build?networkmode=container:victim", wantStatus: deny, wantReason: "joins a namespace allowed_networks can't verify"},
		{name: "ns path under allowed_networks", apply: allowNets("sandbox"), target: "/build?networkmode=ns:/proc/1/ns/net", wantStatus: deny, wantReason: "joins a namespace allowed_networks can't verify"},
		{name: "ambiguous networkmode under allowed_networks", apply: allowNets("sandbox"), target: "/build?networkmode=sandbox&networkmode=none", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "host refused unless the build opts in", apply: allowNets("sandbox"), target: "/build?networkmode=host", wantStatus: deny, wantReason: "host network is not allowed"},
		{name: "container join under restrict_namespace_sharing", apply: restrictNS(), target: "/build?networkmode=container:victim", wantStatus: deny, wantReason: "network namespace sharing with another container is not allowed"},
		{name: "odd-case container join", apply: restrictNS(), target: "/build?networkmode=Container:victim", wantStatus: deny, wantReason: "network namespace sharing with another container is not allowed"},
		{name: "ns path under restrict_namespace_sharing", apply: restrictNS(), target: "/build?networkmode=ns:/proc/1/ns/net", wantStatus: deny, wantReason: "joined by path is not allowed"},
		{name: "container join outside the namespace allowlist", apply: restrictNS("proxy"), target: "/build?networkmode=container:victim", wantStatus: deny, wantReason: `namespace-sharing target "victim" is not in the allowed list`},
		{name: "allowlisted container join", apply: restrictNS("proxy"), target: "/build?networkmode=container:proxy", wantStatus: ok},
		{name: "plain network under restrict_namespace_sharing", apply: restrictNS(), target: "/build?networkmode=appnet", wantStatus: ok},
		{name: "ambiguous networkmode under restrict_namespace_sharing", apply: restrictNS(), target: "/build?networkmode=none&networkmode=container:victim", wantStatus: deny, wantReason: "ambiguous networkmode"},
		{name: "no gate set leaves the build alone", apply: func(*ResourceLimitGuardOptions) {}, target: "/build?networkmode=container:victim", wantStatus: ok},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &internalNetworks{}
			opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
			tt.apply(&opts)
			out := runResourceGuardRequest(t, opts, http.MethodPost, tt.target, "", "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if tt.wantStatus == ok && out.forwarded != 1 {
				t.Fatalf("forwarded = %d, want 1", out.forwarded)
			}
			if tt.wantStatus != ok && out.forwarded != 0 {
				t.Fatalf("forwarded = %d, want 0", out.forwarded)
			}
			if !slices.Equal(fake.lookups, tt.wantLookups) {
				t.Fatalf("lookups = %v, want %v", fake.lookups, tt.wantLookups)
			}
			if tt.wantStatus == deny {
				if !strings.HasPrefix(out.meta.Reason, "build denied: ") || !strings.Contains(out.meta.Reason, tt.wantReason) {
					t.Fatalf("reason = %q, want a build denial containing %q", out.meta.Reason, tt.wantReason)
				}
			}
		})
	}
}

func TestBuildNetworkModeHostFollowsBuildOptIn(t *testing.T) {
	fake := &internalNetworks{}
	opts := ResourceLimitGuardOptions{InspectNetwork: fake.inspect}
	allowNets("sandbox")(&opts)
	opts.Build.AllowHostNetwork = true
	out := runResourceGuardRequest(t, opts, http.MethodPost, "/build?networkmode=host", "", "")
	if out.status != ok || out.forwarded != 1 {
		t.Fatalf("status = %d forwarded = %d, want an allowed build; body: %s", out.status, out.forwarded, out.body)
	}
}

func allowNets(names ...string) func(*ResourceLimitGuardOptions) {
	return func(o *ResourceLimitGuardOptions) {
		o.ContainerCreate.NetworkExposure.AllowedNetworks = names
	}
}

func restrictNS(containers ...string) func(*ResourceLimitGuardOptions) {
	return func(o *ResourceLimitGuardOptions) {
		o.ContainerCreate.RestrictNamespaceSharing = true
		o.ContainerCreate.AllowedNamespaceSharingContainers = containers
	}
}
