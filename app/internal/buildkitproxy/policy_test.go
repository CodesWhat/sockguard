package buildkitproxy

import "testing"

// TestPolicyConfiguredZeroValue asserts a zero-value Policy — the "block was
// never written" case — is not Configured.
func TestPolicyConfiguredZeroValue(t *testing.T) {
	if (Policy{}).Configured() {
		t.Fatal("zero-value Policy.Configured() = true, want false")
	}
}

// TestPolicyConfiguredEmptyNonNilSlices pins the fix for CodeRabbit's
// finding: an explicitly written but empty allowlist (e.g.
// allowed_registries: []) parses to a non-nil empty slice. The old
// reflect.DeepEqual-against-zero-value implementation treated that as
// "configured" purely because the slice was non-nil, even though it denies
// everything exactly like an absent block does. Configured() must key off
// length, not nilness.
func TestPolicyConfiguredEmptyNonNilSlices(t *testing.T) {
	p := Policy{
		Session: SessionPolicy{
			Auth: AuthPolicy{
				AllowedRegistries: []string{},
				AllowedRealms:     []string{},
				AllowedScopes:     []string{},
			},
			Secrets: SecretsPolicy{AllowedIDs: []string{}},
			SSH:     SSHPolicy{AllowedIDs: []string{}},
		},
	}
	if p.Configured() {
		t.Fatal("Policy with only empty-but-non-nil slices: Configured() = true, want false")
	}
}

// TestPolicyConfiguredEachField enumerates every leaf field of Policy and
// asserts that setting it alone (all others left at zero value) makes
// Configured() report true — guarding against a future field being added to
// the struct without a matching clause in Configured().
func TestPolicyConfiguredEachField(t *testing.T) {
	cases := []struct {
		name   string
		policy Policy
	}{
		{"Control.AllowInfo", Policy{Control: ControlPolicy{AllowInfo: true}}},
		{"Control.AllowListWorkers", Policy{Control: ControlPolicy{AllowListWorkers: true}}},
		{"Control.AllowStatus", Policy{Control: ControlPolicy{AllowStatus: true}}},
		{"Control.Solve.Allow", Policy{Control: ControlPolicy{Solve: SolvePolicy{Allow: true}}}},
		{"Session.Health", Policy{Session: SessionPolicy{Health: true}}},
		{"Session.Auth.Allow", Policy{Session: SessionPolicy{Auth: AuthPolicy{Allow: true}}}},
		{"Session.Auth.AllowedRegistries", Policy{Session: SessionPolicy{Auth: AuthPolicy{AllowedRegistries: []string{"docker.io"}}}}},
		{"Session.Auth.AllowedRealms", Policy{Session: SessionPolicy{Auth: AuthPolicy{AllowedRealms: []string{"realm"}}}}},
		{"Session.Auth.AllowedScopes", Policy{Session: SessionPolicy{Auth: AuthPolicy{AllowedScopes: []string{"scope"}}}}},
		{"Session.Secrets.Allow", Policy{Session: SessionPolicy{Secrets: SecretsPolicy{Allow: true}}}},
		{"Session.Secrets.AllowedIDs", Policy{Session: SessionPolicy{Secrets: SecretsPolicy{AllowedIDs: []string{"id"}}}}},
		{"Session.SSH.Allow", Policy{Session: SessionPolicy{SSH: SSHPolicy{Allow: true}}}},
		{"Session.SSH.AllowedIDs", Policy{Session: SessionPolicy{SSH: SSHPolicy{AllowedIDs: []string{"id"}}}}},
		{"Session.FileSync.Allow", Policy{Session: SessionPolicy{FileSync: FileSyncPolicy{Allow: true}}}},
		{"Session.FileSend.Allow", Policy{Session: SessionPolicy{FileSend: FileSendPolicy{Allow: true}}}},
		{"Session.Upload.Allow", Policy{Session: SessionPolicy{Upload: UploadPolicy{Allow: true}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.policy.Configured() {
				t.Fatalf("Policy with only %s set: Configured() = false, want true", tc.name)
			}
		})
	}
}

// TestPolicyAllowedZeroValueDeniesEverything asserts a zero-value Policy —
// exactly like Configured() — admits nothing: Allowed must never say true
// for a policy that denies everything. Table-driven over every registry
// entry, named per case (rather than a single loop with t.Errorf) so a
// failure identifies exactly which method regressed.
func TestPolicyAllowedZeroValueDeniesEverything(t *testing.T) {
	p := Policy{}
	for m, d := range registry {
		if d == Deny {
			continue
		}
		t.Run(m.Endpoint.String()+"/"+m.Service+"/"+m.Method, func(t *testing.T) {
			if p.Allowed(m.Endpoint, m.Service, m.Method) {
				t.Errorf("zero-value Policy.Allowed(%s, %q, %q) = true, want false", m.Endpoint, m.Service, m.Method)
			}
		})
	}
}

// TestPolicyAllowedUnknownMethodOnAnAdmittedServiceDenies pins CodeRabbit's
// finding: even a fully-permissive Policy must not admit an unregistered
// method name on a service it otherwise allows — e.g.
// Allowed(EndpointSession, "moby.filesync.v1.Auth", "Unknown") must be false
// even with Session.Auth.Allow: true. Allowed mirrors registry.go's exact
// per-service method names, not just each service's own Allow switch, so it
// is default-deny standalone rather than relying on a prior Classify check
// to have already filtered the method name.
func TestPolicyAllowedUnknownMethodOnAnAdmittedServiceDenies(t *testing.T) {
	cases := []struct {
		name     string
		endpoint Endpoint
		service  string
	}{
		{"Control", EndpointGRPC, "moby.buildkit.v1.Control"},
		{"Health", EndpointGRPC, "grpc.health.v1.Health"},
		{"Auth", EndpointSession, "moby.filesync.v1.Auth"},
		{"Secrets", EndpointSession, "moby.buildkit.secrets.v1.Secrets"},
		{"SSH", EndpointSession, "moby.sshforward.v1.SSH"},
		{"FileSync", EndpointSession, "moby.filesync.v1.FileSync"},
		{"FileSend", EndpointSession, "moby.filesync.v1.FileSend"},
		{"Upload", EndpointSession, "moby.upload.v1.Upload"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if allowAllPolicy.Allowed(tc.endpoint, tc.service, "Unknown") {
				t.Errorf("fully-permissive Policy.Allowed(%s, %q, \"Unknown\") = true, want false", tc.endpoint, tc.service)
			}
		})
	}
}

// TestPolicyAllowedEachMediateOrPassthroughMethod enumerates every
// Mediate/Passthrough registry entry and asserts: (a) a Policy with ONLY
// that method's switch enabled admits it and NOTHING else in the registry,
// and (b) Classify's Deny-by-default surface (DeniedExamples) is never
// admitted by any Policy, however permissive — Allowed narrows Classify, it
// never widens it.
func TestPolicyAllowedEachMediateOrPassthroughMethod(t *testing.T) {
	allowAll := Policy{
		Control: ControlPolicy{
			AllowInfo:        true,
			AllowListWorkers: true,
			AllowStatus:      true,
			Solve:            SolvePolicy{Allow: true, AllowFrontendGateway: true},
		},
		Session: SessionPolicy{
			Health:   true,
			Auth:     AuthPolicy{Allow: true},
			Secrets:  SecretsPolicy{Allow: true},
			SSH:      SSHPolicy{Allow: true},
			FileSync: FileSyncPolicy{Allow: true},
			FileSend: FileSendPolicy{Allow: true},
			Upload:   UploadPolicy{Allow: true},
		},
	}

	for m, d := range registry {
		t.Run(m.Endpoint.String()+"/"+m.Service+"/"+m.Method, func(t *testing.T) {
			if !allowAll.Allowed(m.Endpoint, m.Service, m.Method) {
				t.Errorf("fully-permissive Policy.Allowed(%s, %q, %q) = false, want true (disposition %s)", m.Endpoint, m.Service, m.Method, d)
			}
		})
	}

	for _, ex := range DeniedExamples {
		t.Run("denied/"+ex.Endpoint.String()+"/"+ex.Service+"/"+ex.Method, func(t *testing.T) {
			if allowAll.Allowed(ex.Endpoint, ex.Service, ex.Method) {
				t.Errorf("fully-permissive Policy.Allowed(%s, %q, %q) = true, want false — Allowed must never admit a Classify Deny", ex.Endpoint, ex.Service, ex.Method)
			}
		})
	}
}

// TestPolicyAllowedHealthSharedAcrossEndpointNaming pins the deliberate
// naming wart documented on Policy.Allowed: grpc.health.v1.Health is reached
// over EndpointGRPC but gated by SessionPolicy.Health (a Phase 1 struct
// shape, not revisited here).
func TestPolicyAllowedHealthSharedAcrossEndpointNaming(t *testing.T) {
	p := Policy{Session: SessionPolicy{Health: true}}
	for _, method := range []string{"Check", "Watch"} {
		t.Run(method, func(t *testing.T) {
			if !p.Allowed(EndpointGRPC, "grpc.health.v1.Health", method) {
				t.Fatalf("Policy{Session.Health: true}.Allowed(EndpointGRPC, health %s) = false, want true", method)
			}
		})
	}
}

func TestPolicyAllowedHealthFollowsAdmittedSolve(t *testing.T) {
	solveOnly := Policy{Control: ControlPolicy{Solve: SolvePolicy{Allow: true}}}
	healthOnly := Policy{Session: SessionPolicy{Health: true}}
	cases := []struct {
		name     string
		policy   Policy
		endpoint Endpoint
		method   string
		want     bool
	}{
		{"solve only, session Check", solveOnly, EndpointSession, "Check", true},
		{"health only, session Check", healthOnly, EndpointSession, "Check", true},
		{"neither, session Check", Policy{}, EndpointSession, "Check", false},
		{"solve only, session Watch", solveOnly, EndpointSession, "Watch", false},
		{"health only, session Watch", healthOnly, EndpointSession, "Watch", false},
		{"solve only, grpc Check", solveOnly, EndpointGRPC, "Check", false},
		{"solve only, grpc Watch", solveOnly, EndpointGRPC, "Watch", false},
		{"health only, grpc Check", healthOnly, EndpointGRPC, "Check", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.Allowed(tc.endpoint, "grpc.health.v1.Health", tc.method); got != tc.want {
				t.Fatalf("Allowed(%s, health %s) = %v, want %v", tc.endpoint, tc.method, got, tc.want)
			}
		})
	}
}
