// Package buildkitproxy — this file carries Phase 3 (issue #185)'s per-
// message policy decision for moby.buildkit.v1.Control's two mediated RPCs:
// evaluateSolveRequest and evaluateStatusRequest. Both take an already-
// decoded message and a Policy and return nil (admit) or a *mediationDenial
// describing the gRPC status and audit reason code to use — pure decision
// functions bridge.go's forwardControlMediated calls after framing/decode
// succeeds, kept free of any http/gRPC-wire concerns so they're unit
// testable without a live bridge.
//
// SolveRequest field-by-field disposition (every field in the vendored
// control.SolveRequest message — a CodeRabbit review of this file's first
// cut flagged that four of them, FrontendInputs/SourcePolicySession/
// CompatibilityVersion/ProxyNetwork, were neither checked nor denied nor
// documented; every field below now has an explicit disposition):
//
//   - Ref (1): must be non-empty (see evaluateSolveRequest's own check,
//     "buildkit_invalid_ref") — an admitted empty Ref would let
//     SessionRegistry.PutRef record ownership of "", and a later
//     Control/Status{Ref:""} call would then pass OwnsRef's check for
//     free.
//   - Definition (2): forwarded byte-for-byte after inspecting each raw LLB
//     operation when Frontend is empty and AllowRunInstructions is false.
//     ExecOps require exact digest approval; malformed or unknown operations
//     and daemon-resolved BuildOps are denied. A named frontend creates its
//     graph inside the daemon; its admission follows checkSolveFrontend and
//     the Dockerfile FileSync guard instead.
//   - ExporterDeprecated / ExporterAttrsDeprecated (3, 4): accepted only as
//     an exact copy of the first modern exporter — see checkSolveCache.
//   - Session (5): names the session the daemon calls back through for
//     Auth/Secrets/SSH/FileSync. It must pass the same canonical identifier
//     validation as POST /session before admission can publish correlated
//     capability state.
//   - Frontend / FrontendAttrs (6, 7): checked — see checkSolveFrontend. A key
//     that asks for an attestation, "attest:*" or its
//     "build-arg:BUILDKIT_ATTEST_*" spelling, is refused whatever its value.
//   - Cache (8): checked — see checkSolveCache/checkCacheEntry.
//   - Entitlements (9): checked — see checkSolveEntitlements.
//   - FrontendInputs (10): denied when non-empty — see
//     checkSolveRemainingFields. Client-supplied LLB graphs substituted
//     into the frontend's own inputs; no reviewed config surface exists to
//     admit them selectively.
//   - Internal (11): forwarded unexamined — only affects whether the
//     daemon records the build in its own history; no policy-relevant
//     effect.
//   - SourcePolicy (12): checked — see checkSolveSourcePolicy.
//   - Exporters (13): checked — see checkSolveExporters.
//   - EnableSessionExporter (14): denied outright — see checkSolveExporters.
//   - SourcePolicySession (15): denied when non-empty — see
//     checkSolveSourcePolicy. Names a session that supplies source-policy
//     rules out of band, which would otherwise bypass the inline
//     SourcePolicy.Rules denial entirely — same no-enabling-knob rationale.
//   - CompatibilityVersion (16): forwarded unexamined — a passive
//     protocol/provenance version marker the solver records and defaults
//     itself when unset; it does not change how the daemon evaluates any
//     of the fields above.
//   - ProxyNetwork (17): denied outright — see checkSolveRemainingFields.
//     Opts the build into buildkitd forwarding its own host proxy
//     configuration (which may embed credentials in a proxy URL) into the
//     build; no reviewed config surface exists to admit it.
package buildkitproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
)

// mediationDenial carries the gRPC status code, audit reason code (one of
// the #185 synthesis's low-cardinality vocabulary — see bridge.go's audit),
// and human-readable message for a Solve/Status call Phase 3's per-message
// checks reject. message is sockguard's own fixed/templated text, or names
// only structural facts already validated as printable (a method/service
// name, a fixed field name) — never raw client-supplied content, per
// CLAUDE.md's "never log secret contents" constraint extended to gRPC status
// messages a client can read back.
type mediationDenial struct {
	code            int
	reasonCode      string
	message         string
	frameReadFailed bool
}

func deny(code int, reasonCode, message string) *mediationDenial {
	return &mediationDenial{code: code, reasonCode: reasonCode, message: message}
}

// BuildKit entitlement identifiers, as sent in SolveRequest.Entitlements.
// Reproduced as string constants rather than imported from moby/buildkit's
// util/entitlements package — this package must never import moby/buildkit's
// implementation graph (see registry.go's package doc).
const (
	entitlementNetworkHost      = "network.host"
	entitlementSecurityInsecure = "security.insecure"
)

// allowedSolveFrontends is Phase 3's fixed frontend allowlist — NOT an
// operator-facing config knob, matching registry.go's own fixed
// classification table convention for "no enabling knob" surfaces. "" is a
// raw LLB Solve with no external frontend image to resolve/execute at all;
// "dockerfile.v0" is BuildKit's built-in, in-process Dockerfile frontend.
// Every other frontend — most notably "gateway.v0", which lets a client name
// an arbitrary frontend IMAGE for buildkitd to pull and execute with control
// over the build via the moby.buildkit.v1.frontend.LLBBridge callback
// service — is denied: LLBBridge is hard-denied surface with no enabling
// knob (registry.go's DeniedExamples), so admitting the frontend that is
// LLBBridge's only way to get invoked would just relocate the same hole.
var allowedSolveFrontends = map[string]bool{
	"":              true,
	"dockerfile.v0": true,
}

// knownFrontendAttrKeys is Phase 3's fixed allowlist of FrontendAttrs keys
// sockguard recognizes well enough to have a policy opinion about. Per the
// #185 synthesis's strict divergence #3, any OTHER key denies the whole
// Solve (buildkit_schema_unsupported) rather than being silently forwarded
// unexamined — a permissive default here is exactly the silent-bypass
// channel divergence #3 rejects. Bumping this set for a new Buildx release
// is a reviewed, committed change, like registry.go's own table.
var knownFrontendAttrKeys = map[string]bool{
	"filename":           true, // path to the Dockerfile within the build context
	"context":            true, // build context: local path or remote URL — see isRemoteContextRef
	"target":             true, // multi-stage build target name
	"platform":           true, // requested output platform(s)
	"cmdline":            true, // frontend-selected alternate command line (e.g. syntax directive override)
	"no-cache":           true,
	"nocache":            true,
	"multi-platform":     true,
	"shm-size":           true,
	"ulimit":             true,
	"hostname":           true,
	"cgroup-parent":      true,
	"image-resolve-mode": true,
	"add-hosts":          true,
	"force-network-mode": true, // gated when the value is "host" — see checkSolveFrontend
}

// knownFrontendAttrPrefixes are FrontendAttrs key FAMILIES rather than exact
// keys: build-arg:<name>, label:<name>, and context:<name> (additional named
// build contexts) each carry an operator-irrelevant suffix chosen by the
// build invocation, not sockguard's schema.
var knownFrontendAttrPrefixes = []string{
	"build-arg:",
	"label:",
	"context:",
}

// AttestationBuildArgPrefix starts the build argument names BuildKit reads as a
// request for an attestation. Its frontend/attestations.Parse lowercases the
// rest of the name, so "BUILDKIT_ATTEST_SBOM" means the same as the
// "attest:sbom" frontend attribute. An SBOM attestation runs the image its
// value names inside the daemon, with network access, outside every RUN check.
const AttestationBuildArgPrefix = "BUILDKIT_ATTEST_"

// isAttestationAttrKey reports whether a FrontendAttrs key asks for an
// attestation, under either spelling.
func isAttestationAttrKey(key string) bool {
	return strings.HasPrefix(key, "attest:") || strings.HasPrefix(key, "build-arg:"+AttestationBuildArgPrefix)
}

// isKnownFrontendAttrKey reports whether key is in Phase 3's fixed
// FrontendAttrs allowlist — an exact match in knownFrontendAttrKeys, or a
// member of one of knownFrontendAttrPrefixes' families.
func isKnownFrontendAttrKey(key string) bool {
	if knownFrontendAttrKeys[key] {
		return true
	}
	for _, prefix := range knownFrontendAttrPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// scpLikeGitRefRegexp detects the scp-style git remote syntax —
// "<user>@<host>:<path>", the form `git clone` accepts with no "://" scheme
// at all (e.g. "bob@example.com:org/repo.git") — reproduced verbatim from
// moby/buildkit's util/sshutil.gitSSHRegex (this package must not import
// buildkit's implementation graph; see registry.go's package doc) so
// isRemoteContextRef classifies exactly the strings BuildKit's own gitutil
// would treat as a git remote, not a narrower or broader guess. A bare
// "user@host" with no colon, or any string with no "@" at all, never
// matches — this is deliberately the SAME ambiguity BuildKit's own detector
// has (a local path that happens to look like "user@host:path" is
// indistinguishable from a real scp-style remote), not a gap introduced
// here.
var scpLikeGitRefRegexp = regexp.MustCompile(`^([a-zA-Z0-9-_]+)@([a-zA-Z0-9-.]+):(.*?)(?:#(.*))?$`)

// isRemoteContextRef reports whether a "context" or "context:<name>"
// FrontendAttrs value names a remote location (a URL-shaped git/http(s)
// context, mirroring classic POST /build's remote-context detection, or an
// scp-style git remote — see scpLikeGitRefRegexp — or the scheme-less
// "host/path.git" form BuildKit v0.13.x retries as https, see
// isImplicitHTTPSGitRef) rather than a path within
// the build context sockguard already treats as local.
func isRemoteContextRef(value string) bool {
	for _, prefix := range []string{"http://", "https://", "git://", "github.com/"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	if strings.Contains(value, "://") {
		return true
	}
	if scpLikeGitRefRegexp.MatchString(value) {
		return true
	}
	return isImplicitHTTPSGitRef(value)
}

// isImplicitHTTPSGitRef reports whether a scheme-less value is a git remote
// BuildKit v0.13.x resolves by retrying it as "https://"+value: the URL must
// have a host and a path ending in ".git" (the "#ref:subdir" fragment and any
// query are not part of the path). Explicit "./" and "../" values are local
// paths. Later BuildKit releases reject such a value, and classifying it as
// remote costs a local path shaped like "dir/repo.git" nothing, since buildx
// never sends one in a context attr.
func isImplicitHTTPSGitRef(value string) bool {
	if strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") {
		return false
	}
	u, err := url.Parse("https://" + value)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.HasSuffix(u.Path, ".git")
}

// registryHostFromImageRef extracts the registry authority from an
// image-like reference, using the same disambiguation rule Docker's own
// reference grammar uses: split on the first '/'; if that first component
// contains neither '.' nor ':', isn't exactly "localhost" and has no uppercase
// letter, it is NOT a registry host at all (it's the first path segment of a repository name on
// the default registry, e.g. "library/alpine") — so the ref resolves to
// "docker.io". Duplicated here in miniature rather than imported from
// internal/filter or internal/config: this package is a dependency-light
// leaf that must not import either (see registry.go's package doc for the
// same constraint applied to grpc-go). ok is false only for an empty ref.
func registryHostFromImageRef(ref string) (host string, ok bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", false
	}
	if idx := strings.Index(ref, "://"); idx >= 0 {
		ref = ref[idx+len("://"):]
	}

	first, _, hasSlash := strings.Cut(ref, "/")
	if hasSlash && first == "" {
		return "", false
	}
	if !hasSlash || (!strings.ContainsAny(first, ".:") && first != "localhost" && first == strings.ToLower(first)) {
		return "docker.io", true
	}
	host = strings.ToLower(first)
	if host == "index.docker.io" {
		host = "docker.io"
	}
	return host, true
}

// evaluateSolveRequest decodes payload as a control.SolveRequest and runs
// every Phase 3 policy check against policy.Control.Solve, in the order the
// #185 synthesis lists them: unknown fields first (nothing else can be
// trusted to mean what it says otherwise), then entitlements, frontend +
// frontend attrs, cache, exporters, source policy, and every other field
// this file examines (checkSolveRemainingFields — see the file's header
// comment for the full field-by-field disposition). Ref presence is
// checked LAST, deliberately: it is a registration precondition ("this
// request is otherwise fully policy-clean, so does it actually name
// something the caller can register ownership of") rather than a content
// check in its own right, and checking it last lets every other check's
// own denial reason surface for a request that's simultaneously invalid in
// more than one way, instead of always short-circuiting on "no ref" first.
// Returns the decoded request (for the caller to read Ref off, for
// ref-registry admission) and a nil denial on success, or a nil request and
// non-nil denial on the first check that fails.
func evaluateSolveRequest(payload []byte, policy Policy) (*control.SolveRequest, *mediationDenial) {
	// Builds are unavailable under owner isolation. A solve can read any local
	// image as a source (a FROM, an image:// LLB source, a gateway resolve)
	// and the exporter then stamps the caller's owner label over the copy, so
	// without source authorization a build is a way to take another owner's
	// image. Refused before the payload is read, whatever its frontend,
	// definition or exporters, since local and tar outputs disclose sources too.
	if policy.ImageOwnership.Owner != "" && !policy.ImageOwnership.sourcesAuthorized {
		return nil, deny(grpcCodePermissionDenied, "buildkit_build_denied_under_ownership", buildkitBuildDeniedUnderOwnership)
	}
	req := &control.SolveRequest{}
	if err := proto.Unmarshal(payload, req); err != nil {
		return nil, deny(grpcCodeInvalidArgument, "buildkit_protocol_error", "malformed SolveRequest")
	}
	if hasUnknownFields(req) {
		return nil, deny(grpcCodeFailedPrecondition, "buildkit_schema_unsupported", "unsupported BuildKit schema")
	}

	solvePolicy := policy.Control.Solve
	if d := checkSolveEntitlements(req.GetEntitlements(), solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveFrontend(req, solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveDefinitionExec(req, solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveDefinitionNetwork(req, solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveDefinitionSources(req.GetDefinition(), solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveDefinitionNested(req.GetDefinition()); d != nil {
		return nil, d
	}
	if d := checkSolveCache(req, solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveExporters(req, solvePolicy); d != nil {
		return nil, d
	}
	if d := checkSolveSourcePolicy(req); d != nil {
		return nil, d
	}
	if d := checkSolveRemainingFields(req); d != nil {
		return nil, d
	}
	if ref := req.GetRef(); ref == "" || len(ref) > maxBuildkitRefBytes {
		// An admitted empty Ref would let SessionRegistry.PutRef record
		// ownership of "" for this session; a later Control/Status{Ref:""}
		// call would then pass OwnsRef's check for free, without ever
		// having named a ref this session actually solved. Deny before
		// registration rather than let PutRef see it at all.
		return nil, deny(grpcCodeInvalidArgument, "buildkit_invalid_ref", "solve request ref is missing or too long")
	}
	if _, ok := canonicalBuildkitSessionID(req.GetSession()); !ok {
		return nil, deny(grpcCodeInvalidArgument, "buildkit_invalid_session", "solve request session identifier is invalid")
	}

	return req, nil
}

// checkSolveEntitlements enforces the #185 synthesis's entitlement rules:
// network.host requires AllowHostNetwork, security.insecure is denied
// outright regardless of policy (no v1.7 enabling knob), and any entitlement
// string sockguard doesn't recognize is denied rather than silently admitted
// — an unknown entitlement is a signal sockguard cannot evaluate, and per
// this package's default-deny identity an unevaluable signal must not pass.
func checkSolveEntitlements(entitlements []string, solvePolicy SolvePolicy) *mediationDenial {
	for _, e := range entitlements {
		switch e {
		case entitlementSecurityInsecure:
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "the security.insecure entitlement is denied")
		case entitlementNetworkHost:
			if solvePolicy.RequireInternalNetworks {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "the network.host entitlement is not allowed while require_internal_networks is set")
			}
			if !solvePolicy.AllowHostNetwork {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "the network.host entitlement requires this profile's allow_host_network")
			}
		default:
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "unrecognized entitlement")
		}
	}
	return nil
}

// checkSolveFrontend enforces the frontend allowlist and, for each
// FrontendAttrs entry, the known-key allowlist plus the two attrs that map
// onto an existing request_body.build semantic: "context"/"context:<name>"
// naming a remote location requires AllowRemoteContext, and
// "force-network-mode" == "host" requires AllowHostNetwork (the frontend's
// own default-network-mode knob, independent of the Entitlements-level
// network.host check above — a Dockerfile build can request host networking
// for its RUN instructions this way without ever setting the SolveRequest
// entitlement itself).
func checkSolveFrontend(req *control.SolveRequest, solvePolicy SolvePolicy) *mediationDenial {
	if !allowedSolveFrontends[req.GetFrontend()] {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "frontend is not permitted")
	}

	for key, value := range req.GetFrontendAttrs() {
		// Ahead of the allowlist, which admits every "build-arg:" name.
		if isAttestationAttrKey(key) {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "build attestations are not supported: remove --provenance, --sbom, --attest and any BUILDKIT_ATTEST_ build argument")
		}
		if !isKnownFrontendAttrKey(key) {
			return deny(grpcCodeFailedPrecondition, "buildkit_schema_unsupported", "unsupported BuildKit schema")
		}
		switch {
		case key == "build-arg:BUILDKIT_SYNTAX" && solvePolicy.RequireInternalNetworks:
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "a BuildKit syntax frontend can't be held to no network while require_internal_networks is set")
		case key == "cmdline" && value != "" && solvePolicy.RequireInternalNetworks:
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "a frontend command line can't be held to no network while require_internal_networks is set")
		case key == "build-arg:BUILDKIT_SYNTAX" && !solvePolicy.AllowRunInstructions:
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "BuildKit syntax frontend overrides cannot be inspected while RUN instructions are restricted")
		case (key == "context" || strings.HasPrefix(key, "context:")) && isRemoteContextRef(value):
			if !solvePolicy.AllowRemoteContext {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "a remote build context requires this profile's allow_remote_context")
			}
			// A genuinely-remote git/HTTP context has buildkitd fetch the
			// Dockerfile ITSELF from the client-named URL — no FileSync/DiffCopy
			// stream carries it, so filesync.go's hold-and-inspect never sees it
			// and cannot enforce allow_run_instructions on it. Mirror classic
			// POST /build (internal/filter/build.go), which denies exactly this
			// combination rather than let a remote context bypass the RUN gate.
			// An "http://buildkit-session/<id>" upload-session value gets no
			// exemption here: against real BuildKit (frontend/dockerui's
			// initContext), an HTTP(s)-shaped context — upload-session URLs
			// included — can have bctx.dockerfile set directly from the fetched
			// context archive itself, bypassing the "dockerfile"-named
			// FileSync/DiffCopy stream filesync.go's hold-and-inspect relies on
			// entirely. There is no way to tell from FrontendAttrs alone whether
			// a given upload-session context will resolve that way, so it must
			// be treated the same as any other remote-shaped context.
			if !solvePolicy.AllowRunInstructions {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "a remote build context cannot be inspected while RUN instructions are restricted")
			}
			// The fetched Dockerfile can carry a # syntax directive, and an
			// external frontend can't be held to no network.
			if solvePolicy.RequireInternalNetworks {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "a remote build context can't be inspected for a syntax frontend, which can't be held to no network while require_internal_networks is set")
			}
		case key == "force-network-mode" && value == "host":
			if !solvePolicy.AllowHostNetwork {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "force-network-mode=host requires this profile's allow_host_network")
			}
		}
	}
	// With require_internal_networks set, a Dockerfile build's RUN steps have
	// to run with no network. Leaving force-network-mode out means the sandbox
	// network, which has egress, so only "none" passes (docker buildx build
	// --network none). Raw LLB has no such attr; its ExecOps are checked in
	// definitionNetworkIsolated. A syntax frontend is refused above (build-arg
	// and cmdline) and in the Dockerfile's FileSync stream, since it builds its
	// own graph inside the daemon and can ignore this attr.
	if solvePolicy.RequireInternalNetworks && req.GetFrontend() == "dockerfile.v0" && req.GetFrontendAttrs()["force-network-mode"] != "none" {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "require_internal_networks needs force-network-mode=none on a Dockerfile build (docker buildx build --network none)")
	}
	return nil
}

// definitionNetworkIsolated reports whether every ExecOp in def runs with
// NetMode NONE, the only mode with no egress (UNSET is the sandbox network and
// HOST is the host's). An operation that can't be read is not isolated.
func definitionNetworkIsolated(def *pb.Definition) bool {
	for _, raw := range def.GetDef() {
		op := &pb.Op{}
		if err := proto.Unmarshal(raw, op); err != nil || hasUnknownFields(op) {
			return false
		}
		if exec := op.GetExec(); exec != nil && exec.GetNetwork() != pb.NetMode_NONE {
			return false
		}
	}
	return true
}

// checkSolveDefinitionNetwork refuses a raw LLB Solve whose ExecOps can reach
// the network while require_internal_networks is set. It runs whatever
// allow_run_instructions says, since that gate only decides whether an ExecOp
// is approved, not what network it gets.
func checkSolveDefinitionNetwork(req *control.SolveRequest, solvePolicy SolvePolicy) *mediationDenial {
	if !solvePolicy.RequireInternalNetworks || definitionNetworkIsolated(req.GetDefinition()) {
		return nil
	}
	return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "require_internal_networks needs every exec operation to use no network")
}

// checkSolveDefinitionExec enforces AllowRunInstructions against a raw,
// frontend-less Solve (Frontend == ""). Unlike a dockerfile.v0 solve — whose
// RUN instructions arrive as Dockerfile text the daemon's embedded frontend
// resolves from the build context — a frontend-less Solve embeds command
// execution directly in its own LLB op graph: solver/pb/ops.proto's ExecOp
// is precisely what a Dockerfile RUN instruction compiles down to. The
// Definition carrying that graph is opaque `repeated bytes` at the
// SolveRequest level (each entry an individually-marshaled pb.Op), so
// protowalk.go's reflection-based unknown-field walk cannot see inside it —
// definitionExecAllowed does a second, targeted proto.Unmarshal pass per Op
// instead.
func checkSolveDefinitionExec(req *control.SolveRequest, solvePolicy SolvePolicy) *mediationDenial {
	if req.GetFrontend() != "" || solvePolicy.AllowRunInstructions {
		return nil
	}
	if !definitionExecAllowed(req.GetDefinition(), solvePolicy) {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "RUN instructions are not allowed")
	}
	return nil
}

// definitionExecAllowed admits only individually approved ExecOps. The digest
// covers the original operation bytes, including its input references. BuildOp
// loads another graph from a filesystem result inside the daemon, so its
// optional inline Def cannot prove it safe to execute.
func definitionExecAllowed(def *pb.Definition, policy SolvePolicy) bool {
	for _, opBytes := range def.GetDef() {
		op := &pb.Op{}
		if err := proto.Unmarshal(opBytes, op); err != nil || hasUnknownFields(op) {
			return false
		}
		if op.GetBuild() != nil {
			return false
		}
		if exec := op.GetExec(); exec != nil {
			if len(exec.GetMeta().GetArgs()) == 0 || exec.GetMeta().GetArgs()[0] == "" || exec.GetSecurity() != pb.SecurityMode_SANDBOX || len(exec.GetCdiDevices()) != 0 {
				return false
			}
			switch exec.GetNetwork() {
			case pb.NetMode_UNSET, pb.NetMode_NONE:
			case pb.NetMode_HOST:
				if !policy.AllowHostNetwork {
					return false
				}
			default:
				return false
			}
			sum := sha256.Sum256(opBytes)
			if _, ok := policy.AllowedExecDigests["sha256:"+hex.EncodeToString(sum[:])]; !ok {
				return false
			}
		}
	}
	return true
}

// Remote raw LLB sources require the remote-context grant. All sources must
// inherit the namespaced Solve session: rewriting an embedded override would
// change its op digest and every downstream approval.
func checkSolveDefinitionSources(def *pb.Definition, policy SolvePolicy) *mediationDenial {
	for _, raw := range def.GetDef() {
		op := &pb.Op{}
		if err := proto.Unmarshal(raw, op); err != nil || hasUnknownFields(op) {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "LLB source session cannot be inspected")
		}
		identifier := op.GetSource().GetIdentifier()
		if !policy.AllowRemoteContext && (strings.HasPrefix(identifier, "http://") || strings.HasPrefix(identifier, "https://") || strings.HasPrefix(identifier, "git://")) {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "remote LLB sources are not allowed")
		}
		if policy.RequireInternalNetworks && remoteLLBSource(identifier) {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "require_internal_networks refuses LLB sources that fetch from the network")
		}
		attrs := op.GetSource().GetAttrs()
		if (attrs["local.session"] != "" && attrs["local.session"] != policy.returnedSourceSession) || attrs["oci.session"] != "" {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "LLB sources must inherit the Solve session")
		}
	}
	return nil
}

// remoteLLBSource reports whether a raw LLB SourceOp identifier makes the
// daemon fetch over the network: http, https, git, ssh or any other scheme
// except the image, local and OCI layout sources, or a git@host:path form.
// Image pulls have their own policy.
func remoteLLBSource(identifier string) bool {
	for _, local := range []string{"docker-image://", "local://", "oci-layout://"} {
		if strings.HasPrefix(identifier, local) {
			return false
		}
	}
	return strings.Contains(identifier, "://") || strings.Contains(identifier, "@")
}

// checkSolveDefinitionNested refuses a BuildOp whatever RUN policy is in
// force. It loads a second LLB graph from a filesystem result inside the
// daemon, so the source, session and exec checks that walk this definition
// never see the operations that graph runs or the sources it fetches. The
// frontend gateway refuses the same shape (checkGatewayDefinition), and the
// direct Solve path has to hold the same line: allow_run_instructions
// approves exec digests, not a graph that cannot be read.
func checkSolveDefinitionNested(def *pb.Definition) *mediationDenial {
	for _, raw := range def.GetDef() {
		op := &pb.Op{}
		if err := proto.Unmarshal(raw, op); err != nil || hasUnknownFields(op) || op.GetBuild() != nil {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "nested daemon-resolved builds cannot be inspected")
		}
	}
	return nil
}

// checkSolveCache enforces the cache import/export allowlists. The
// deprecated pre-0.4.0 singular cache-ref fields (CacheOptions.
// ExportRefDeprecated/ImportRefsDeprecated/ExportAttrsDeprecated) are denied
// outright rather than translated into the modern Exports/Imports shape the
// way buildkitd itself would: sockguard's allowlist enforcement below only
// ever inspects Exports/Imports, so silently accepting the deprecated
// fields unenforced would be a real bypass channel for an ostensibly
// unknown-but-actually-just-old wire shape, not a compatibility nicety.
func checkSolveCache(req *control.SolveRequest, solvePolicy SolvePolicy) *mediationDenial {
	if req.GetExporterDeprecated() != "" || len(req.GetExporterAttrsDeprecated()) > 0 {
		// Current BuildKit clients also send the first exporter in the legacy
		// fields. Both daemon interpretations must describe the same policy.
		if len(req.Exporters) == 0 || req.ExporterDeprecated == "" || req.ExporterDeprecated != req.Exporters[0].GetType() || !maps.Equal(req.ExporterAttrsDeprecated, req.Exporters[0].GetAttrs()) {
			return deny(grpcCodeFailedPrecondition, "buildkit_schema_unsupported", "unsupported BuildKit schema")
		}
	}

	cache := req.GetCache()
	if cache == nil {
		return nil
	}
	if cache.GetExportRefDeprecated() != "" || len(cache.GetImportRefsDeprecated()) > 0 || len(cache.GetExportAttrsDeprecated()) > 0 {
		return deny(grpcCodeFailedPrecondition, "buildkit_schema_unsupported", "unsupported BuildKit schema")
	}

	for _, entry := range cache.GetImports() {
		if d := checkCacheEntry(entry, solvePolicy.AllowedCacheImportTypes, solvePolicy.AllowedCacheRegistries); d != nil {
			return d
		}
	}
	for _, entry := range cache.GetExports() {
		if d := checkCacheEntry(entry, solvePolicy.AllowedCacheExportTypes, solvePolicy.AllowedCacheRegistries); d != nil {
			return d
		}
	}
	return nil
}

// checkCacheEntry validates one CacheOptionsEntry (an import or an export)
// against its direction's type allowlist and, for the "registry" type, the
// shared cache-registry allowlist. The denial message never includes
// entry.GetType() — that's raw client-supplied content, and this package's
// own mediationDenial doc comment forbids echoing it back into a
// client-readable Grpc-Message.
func checkCacheEntry(entry *control.CacheOptionsEntry, allowedTypes, allowedRegistries []string) *mediationDenial {
	if entry == nil {
		return nil
	}
	if !slices.Contains(allowedTypes, entry.GetType()) {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "cache type is not permitted")
	}
	if entry.GetType() != "registry" {
		return nil
	}
	host, ok := registryHostFromImageRef(entry.GetAttrs()["ref"])
	if !ok || !slices.Contains(allowedRegistries, host) {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "cache registry is not permitted")
	}
	return nil
}

// checkSolveExporters enforces the exporter type allowlist, the exporter
// registry allowlist for an "image" exporter that pushes, and denies
// EnableSessionExporter outright: that flag opts into the session-based
// exporter negotiation handled by moby.exporter.v1.Exporter, which is
// hard-denied surface with no v1.7 enabling knob (registry.go's
// DeniedExamples) — admitting the flag here would just let a build declare
// intent to use a service the bridge only rejects once the daemon actually
// tries to call back into it.
//
// The "push" attr is parsed with strconv.ParseBool, matching BuildKit's own
// image exporter (which runs the identical attr through ParseBool) rather
// than a bare `== "true"` comparison — "1", "T", "TRUE", etc. all enable
// pushing in the real exporter and must not skip the registry check here. A
// value ParseBool can't evaluate is denied outright rather than treated as
// false: a push attribute sockguard cannot classify must not silently pass.
// "name" may hold multiple comma-separated image refs (BuildKit pushes each
// one), so every ref's registry — not just the first — must clear
// AllowedExporterRegistries; an empty name with push enabled is denied since
// there is nothing to validate.
func checkSolveExporters(req *control.SolveRequest, solvePolicy SolvePolicy) *mediationDenial {
	for _, exp := range req.GetExporters() {
		if exp == nil {
			continue
		}
		if !slices.Contains(solvePolicy.AllowedExporters, exp.GetType()) {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "exporter type is not permitted")
		}
		attrs := exp.GetAttrs()
		push, ok := ExporterPushRequested(exp.GetType(), attrs)
		if !ok {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "exporter push value is not a supported boolean")
		}
		if !push {
			continue
		}

		name := attrs["name"]
		if name == "" {
			return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "exporter push registry is not permitted")
		}
		for _, ref := range strings.Split(name, ",") {
			host, ok := registryHostFromImageRef(ref)
			if !ok || !slices.Contains(solvePolicy.AllowedExporterRegistries, host) {
				return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "exporter push registry is not permitted")
			}
		}
	}
	if req.GetEnableSessionExporter() {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "session-based exporter negotiation is not supported")
	}
	return nil
}

// exporterMayPush reports whether an exporter type runs BuildKit's image
// exporter, the only one that honors push and name. "moby" is Docker's
// spelling of it: the daemon's worker hands the same attributes to the image
// exporter, so a destination named under either spelling is a registry write
// and gets the same allowlist check.
func exporterMayPush(exporterType string) bool {
	return exporterType == "image" || exporterType == "moby"
}

// ExporterPushRequested reports whether an exporter of this type with these
// attributes pushes to a registry. ok is false when the push value isn't a
// boolean, which a caller has to refuse. That includes an empty value, which
// BuildKit reads as true. checkSolveExporters and the classic POST /build gate
// in internal/filter both decide with this.
func ExporterPushRequested(exporterType string, attrs map[string]string) (push, ok bool) {
	raw, present := attrs["push"]
	if !present || !exporterMayPush(exporterType) {
		return false, true
	}
	push, err := strconv.ParseBool(raw)
	return push, err == nil
}

// checkSolveSourcePolicy denies any Solve carrying a non-empty source
// policy outright: source policy rules can rewrite image references at
// solve time, which could otherwise be used to route around sockguard's own
// registry allowlists elsewhere in the proxy, and no phase has added a
// config surface to review/allow specific rewrite rules — matching the
// "no enabling knob" posture registry.go's DeniedExamples uses for other
// unaudited surfaces. SourcePolicySession (field 15) gets the identical
// denial and rationale: it names a session that supplies source-policy
// rules out of band instead of inline, which would otherwise bypass the
// inline-rules check above entirely while achieving the exact same
// image-reference rewriting.
func checkSolveSourcePolicy(req *control.SolveRequest) *mediationDenial {
	if req.GetSourcePolicy() != nil && len(req.GetSourcePolicy().GetRules()) > 0 {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "source policy rules are not supported")
	}
	if req.GetSourcePolicySession() != "" {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "source policy rules are not supported")
	}
	return nil
}

// checkSolveRemainingFields disposes of the SolveRequest fields no other
// check function examines — see this file's header comment for the full
// field-by-field audit. FrontendInputs (client-supplied LLB input graphs
// substituted into the frontend's own inputs) and ProxyNetwork (opts the
// build into buildkitd forwarding its own host proxy configuration —
// potentially including credentials embedded in a proxy URL — into the
// build) are both denied outright: neither has a reviewed config surface,
// matching this file's "no enabling knob" posture for other unaudited
// surfaces. CompatibilityVersion, Internal, and Definition need no gate;
// Session is validated separately in evaluateSolveRequest before admission.
func checkSolveRemainingFields(req *control.SolveRequest) *mediationDenial {
	if len(req.GetFrontendInputs()) > 0 {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "frontend inputs are not supported")
	}
	if req.GetProxyNetwork() {
		return deny(grpcCodePermissionDenied, "buildkit_policy_denied", "proxy network is not supported")
	}
	return nil
}

// evaluateStatusRequest decodes payload as a control.StatusRequest and
// checks it for unknown fields. Ref-ownership (the #185 synthesis's "belongs
// to an admitted Solve from the same client identity + profile" rule) is
// deliberately NOT checked here — it needs the bridge's SessionRegistry and
// SessionKey, which this decode-only, bridge-independent function has no
// access to and shouldn't: see bridge.go's forwardControlMediated, which
// calls this first and then separately consults
// SessionRegistry.OwnsRef(b.session.Key, req.GetRef()) before admitting.
func evaluateStatusRequest(payload []byte) (*control.StatusRequest, *mediationDenial) {
	req := &control.StatusRequest{}
	if err := proto.Unmarshal(payload, req); err != nil {
		return nil, deny(grpcCodeInvalidArgument, "buildkit_protocol_error", "malformed StatusRequest")
	}
	if hasUnknownFields(req) {
		return nil, deny(grpcCodeFailedPrecondition, "buildkit_schema_unsupported", "unsupported BuildKit schema")
	}
	return req, nil
}

// buildkitBuildDeniedUnderOwnership is the message for a Solve refused because
// owner isolation is active. See evaluateSolveRequest.
const buildkitBuildDeniedUnderOwnership = "image builds are unavailable while owner isolation is enabled: build sources are not owner-checked"
