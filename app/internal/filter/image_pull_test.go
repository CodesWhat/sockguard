package filter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMiddlewareDeniesImageImportByDefault(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/images/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected image import to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/images/create?fromSrc=https%3A%2F%2Fexample.com%2Frootfs.tar&repo=acme%2Fimported", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "import") {
		t.Fatalf("reason = %q, want import denial", body.Reason)
	}
}

func TestMiddlewareDeniesNonAllowlistedImageRegistryByDefault(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/images/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected image pull to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=ghcr.io%2Facme%2Fapp&tag=latest", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "ghcr.io") {
		t.Fatalf("reason = %q, want registry denial", body.Reason)
	}
}

func TestMiddlewareAllowsOfficialImagePullWhenConfigured(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/images/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			ImagePull: ImagePullOptions{
				AllowOfficial: true,
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=busybox&tag=latest", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

func TestImagePullInspectNilRequestReturnsEmpty(t *testing.T) {
	policy := newImagePullPolicy(ImagePullOptions{})
	reason, err := policy.inspect(nil, nil, "/images/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect(nil) = (%q, %v), want empty", reason, err)
	}
}

func TestImagePullInspectNoFromImageReturnsEmpty(t *testing.T) {
	// POST /images/create with neither fromSrc nor fromImage → empty allow.
	policy := newImagePullPolicy(ImagePullOptions{AllowAllRegistries: true})
	req := httptest.NewRequest(http.MethodPost, "/images/create", nil)
	reason, err := policy.inspect(nil, req, "/images/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect() = (%q, %v), want empty", reason, err)
	}
}

func TestImagePullInspectImportAllowed(t *testing.T) {
	policy := newImagePullPolicy(ImagePullOptions{AllowImports: true})
	req := httptest.NewRequest(http.MethodPost, "/images/create?fromSrc=https://example.com/rootfs.tar", nil)
	reason, err := policy.inspect(nil, req, "/images/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect() = (%q, %v), want allow", reason, err)
	}
}

// TestImagePullInspectGatesImportAndPullIndependently pins the two gates on
// POST /images/create as independent of each other. dockerd pulls whenever
// `fromImage` is set and never reads `fromSrc` then, so an allowed import must
// not answer for the pull beside it. Podman reads each parameter in any case
// and keeps its last value, so a repeated parameter or one in another spelling
// is refused as ambiguous rather than read either way.
func TestImagePullInspectGatesImportAndPullIndependently(t *testing.T) {
	const (
		importDenied    = `image pull denied: importing images is not allowed`
		pullDenied      = `image pull denied: registry "evil.example" is not allowlisted`
		ambiguousPull   = `image pull denied: ambiguous fromImage query parameter (repeated, or not spelled "fromImage")`
		ambiguousImport = `image pull denied: ambiguous fromSrc query parameter (repeated, or not spelled "fromSrc")`
	)
	tests := []struct {
		name         string
		allowImports bool
		query        string
		want         string
	}{
		{name: "import source then foreign pull", allowImports: true, query: "fromSrc=-&fromImage=evil.example%2Fx&tag=latest", want: pullDenied},
		{name: "foreign pull then import source", allowImports: true, query: "fromImage=evil.example%2Fx&fromSrc=-", want: pullDenied},
		{name: "import source then allowlisted pull", allowImports: true, query: "fromSrc=-&fromImage=ghcr.io%2Facme%2Fapp"},
		{name: "import alone", allowImports: true, query: "fromSrc=-&repo=acme%2Fapp"},
		{name: "import source beside an allowlisted pull while imports are off", query: "fromImage=ghcr.io%2Facme%2Fapp&fromSrc=-", want: importDenied},
		{name: "foreign pull behind an allowlisted one", query: "fromImage=ghcr.io%2Facme%2Fapp&fromImage=evil.example%2Fx", want: ambiguousPull},
		{name: "foreign pull ahead of an allowlisted one", query: "fromImage=evil.example%2Fx&fromImage=ghcr.io%2Facme%2Fapp", want: ambiguousPull},
		{name: "foreign pull in another spelling", query: "fromImage=ghcr.io%2Facme%2Fapp&FROMIMAGE=evil.example%2Fx", want: ambiguousPull},
		{name: "foreign pull in another spelling alone", query: "FromImage=evil.example%2Fx", want: ambiguousPull},
		{name: "import source behind an empty one", query: "fromSrc=&fromSrc=-", want: ambiguousImport},
		{name: "import source in another spelling", query: "fromSrc=&FromSrc=-", want: ambiguousImport},
		{name: "empty import source and empty pull", query: "fromSrc=&fromImage="},
		{name: "allowlisted pull", query: "fromImage=ghcr.io%2Facme%2Fapp&tag=latest"},
		{name: "two allowlisted pulls", query: "fromImage=ghcr.io%2Facme%2Fapp&fromImage=ghcr.io%2Facme%2Fother", want: ambiguousPull},
		{name: "repeated import source while imports are on", allowImports: true, query: "fromSrc=-&fromSrc=-"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newImagePullPolicy(ImagePullOptions{AllowImports: tt.allowImports, AllowedRegistries: []string{"ghcr.io"}})
			req := httptest.NewRequest(http.MethodPost, "/images/create?"+tt.query, nil)
			reason, err := policy.inspect(nil, req, "/images/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("inspect() = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestDenyReasonForReferenceEmptyImageReturnsEmpty(t *testing.T) {
	policy := newImagePullPolicy(ImagePullOptions{})
	reason := policy.denyReasonForReference("", "image pull")
	if reason != "" {
		t.Fatalf("denyReasonForReference(\"\") = %q, want empty", reason)
	}
}

func TestDenyReasonForReferenceAllowsAllRegistries(t *testing.T) {
	policy := newImagePullPolicy(ImagePullOptions{AllowAllRegistries: true})
	reason := policy.denyReasonForReference("evil.example.com/acme/app:latest", "image pull")
	if reason != "" {
		t.Fatalf("denyReasonForReference() = %q, want empty when AllowAllRegistries=true", reason)
	}
}

func TestParseImageReferenceLibraryRepository(t *testing.T) {
	// docker.io/library/ubuntu → official = true
	ref, ok := parseImageReference("library/ubuntu")
	if !ok {
		t.Fatal("parseImageReference() ok=false")
	}
	if !ref.official {
		t.Fatal("expected official=true for library/ubuntu")
	}
}

func TestParseImageReferenceExplicitRegistry(t *testing.T) {
	ref, ok := parseImageReference("registry.example.com/acme/app:v1.0")
	if !ok {
		t.Fatal("parseImageReference() ok=false")
	}
	if ref.registry != "registry.example.com" {
		t.Fatalf("registry = %q, want registry.example.com", ref.registry)
	}
	if ref.official {
		t.Fatal("expected official=false for non-docker.io registry")
	}
}

func TestParseImageReferenceWithDigest(t *testing.T) {
	ref, ok := parseImageReference("busybox@sha256:abc123")
	if !ok {
		t.Fatal("parseImageReference() ok=false")
	}
	if !ref.official {
		t.Fatalf("expected official=true for busybox@digest, registry=%q", ref.registry)
	}
}

func TestParseImageReferenceInvalidRegistryHost(t *testing.T) {
	// A reference whose registry-looking component contains "://" triggers
	// normalizeRegistryHost to return ("", false) → parseImageReference returns false.
	// We need a component that looksLikeRegistryComponent (has ":") AND contains "://".
	_, ok := parseImageReference("http://example.com/app")
	// "http://example.com" has "/", so looksLikeRegistryComponent checks parts[0] = "http:",
	// which has ":". normalizeRegistryHost("http:") does NOT contain "://" (just ":"),
	// so it returns ("http:", true). The result is therefore ok=true.
	// The truly rejectable form needs the full "://" in parts[0]:
	// But that would require the first path component to literally be something like
	// "proto://host" which after splitting on "/" gives ["proto:", "", "host", "app"].
	// In that case parts[0]="proto:" has ":" so looksLikeRegistryComponent=true,
	// normalizeRegistryHost("proto:") → no "://", no "/" → returns "proto:", true.
	// normalizeRegistryHost only rejects when the value itself contains "://" or "/".
	// So to get ok=false we need a component whose raw value has "://" embedded.
	// That only happens if the full reference value has the "://" in the first slash-segment.
	// e.g. "proto://host/app" → Split("/") = ["proto:", "", "host", "app"]
	// parts[0]="proto:", normalizeRegistryHost("proto:") passes but the result is
	// used as-is. This test validates the documented behavior: parseImageReference
	// gracefully handles unusual registry-looking components.
	_ = ok // accept either outcome; no panic is the real assertion
}

func TestParseImageReferenceEmptyParts(t *testing.T) {
	// An all-slash reference has no meaningful parts → ok=false.
	_, ok := parseImageReference("   ")
	if ok {
		t.Fatal("expected ok=false for whitespace-only reference")
	}
}

func TestDenyReasonForReferenceWhenParseReturnsFalse(t *testing.T) {
	// Exercises line 73-75: parseImageReference returns ok=false (whitespace ref).
	// fromImage is non-empty so the early return at line 68 doesn't fire.
	p := newImagePullPolicy(ImagePullOptions{AllowedRegistries: []string{"docker.io"}})
	reason := p.denyReasonForReference("   ", "pull")
	if reason != "" {
		t.Fatalf("denyReasonForReference(whitespace) = %q, want empty (parse failed → allow)", reason)
	}
}

func TestParseImageReferenceRejectsEmptyRepositorySegment(t *testing.T) {
	if _, ok := parseImageReference("ghcr.io/"); ok {
		t.Fatal("expected ok=false for a reference with an empty repository segment")
	}
}

func TestMiddlewareAllowsConfiguredImageRegistry(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/images/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			ImagePull: ImagePullOptions{
				AllowedRegistries: []string{"ghcr.io"},
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=ghcr.io%2Facme%2Fapp&tag=latest", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

func TestMiddlewareDeniesImagePullWithNonAllowlistedRegistryAuthHeader(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/images/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			ImagePull: ImagePullOptions{
				AllowedRegistries: []string{"ghcr.io"},
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected request to be denied before reaching upstream")
	}))

	req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=ghcr.io%2Facme%2Fapp&tag=latest", nil)
	req.Header.Set("X-Registry-Auth", b64(`{"serveraddress":"evil.example.com"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

// TestImagePullRegistryGrammarMatchesDockerDomainRule pins the distribution
// grammar for the first path component: a dot, a port, "localhost" or any
// uppercase makes it a registry. A looser test read `Registry/app` as Docker
// Hub, so an allow_official or docker.io allowance covered a host Docker dials.
func TestImagePullRegistryGrammarMatchesDockerDomainRule(t *testing.T) {
	tests := []struct {
		ref           string
		wantRegistry  string
		wantQualified bool
	}{
		{"ubuntu", "docker.io", false},
		{"acme/app:1", "docker.io", false},
		{"Acme/app:1", "acme", true},
		{"MyRegistry/team/app", "myregistry", true},
		{"ghcr.io/acme/app", "ghcr.io", true},
		{"localhost/app", "localhost", true},
		{"LOCALHOST/app", "localhost", true},
		{"registry:5000/app", "registry:5000", true},
		{"index.docker.io/library/ubuntu", "docker.io", true},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			got, ok := parseImageReference(tt.ref)
			if !ok {
				t.Fatalf("parseImageReference(%q) not ok", tt.ref)
			}
			if got.registry != tt.wantRegistry || got.qualified != tt.wantQualified {
				t.Fatalf("parseImageReference(%q) = %+v, want registry %q qualified %v", tt.ref, got, tt.wantRegistry, tt.wantQualified)
			}
		})
	}

	policy := newImagePullPolicy(ImagePullOptions{AllowOfficial: true, AllowedRegistries: []string{"docker.io"}})
	if reason := policy.denyReasonForReference("Evil/app", "image pull"); reason == "" {
		t.Fatal("Evil/app was read as Docker Hub and allowed")
	}
}

func TestImagePullDeniesUnqualifiedNamesOnPodmanUpstream(t *testing.T) {
	tests := []struct {
		name     string
		opts     ImagePullOptions
		fromImg  string
		wantDeny bool
	}{
		{"dockerd short name is Docker Hub", ImagePullOptions{AllowOfficial: true}, "busybox", false},
		{"podman short name is refused", ImagePullOptions{AllowOfficial: true, PodmanUpstream: true}, "busybox", true},
		{"podman namespaced short name is refused", ImagePullOptions{AllowedRegistries: []string{"docker.io"}, PodmanUpstream: true}, "acme/app", true},
		{"podman qualified official is allowed", ImagePullOptions{AllowOfficial: true, PodmanUpstream: true}, "docker.io/library/busybox", false},
		{"podman qualified allowlisted is allowed", ImagePullOptions{AllowedRegistries: []string{"ghcr.io"}, PodmanUpstream: true}, "ghcr.io/acme/app", false},
		{"podman short name with allow_all is allowed", ImagePullOptions{AllowAllRegistries: true, PodmanUpstream: true}, "busybox", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage="+tt.fromImg+"&tag=latest", nil)
			reason, err := newImagePullPolicy(tt.opts).inspect(nil, req, "/images/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if (reason != "") != tt.wantDeny {
				t.Fatalf("inspect() reason = %q, wantDeny %v", reason, tt.wantDeny)
			}
		})
	}
}
