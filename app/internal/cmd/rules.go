package cmd

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
)

var (
	validateConfig = config.Validate
	// validateConfigStructural is the filesystem-free validator used for a
	// candidate config that arrived over the admin API. See
	// config.ValidateStructural.
	validateConfigStructural = config.ValidateStructural
	compileFilterRule        = filter.CompileRule
)

type bodySensitiveWriteEndpoint struct {
	method          string
	path            string
	identifierShape catalogIdentifierShape
	exclusions      []catalogPathExclusion
}

type sensitiveExfilEndpoint struct {
	method          string
	path            string
	identifierShape catalogIdentifierShape
	exclusions      []catalogPathExclusion
}

type catalogPathExclusion struct {
	path            string
	identifierShape catalogIdentifierShape
}

// bodySensitiveWriteEndpoints, buildkitTunnelEndpoints and
// sensitiveExfilEndpoints are derived from the route table. See
// route_endpoints.go.
var (
	bodySensitiveWriteEndpoints = derivedBodySensitiveWriteEndpoints()
	buildkitTunnelEndpoints     = derivedBuildkitTunnelEndpoints()
	sensitiveExfilEndpoints     = derivedSensitiveExfilEndpoints()
)

type buildkitTunnelEndpoint struct {
	method string
	path   string
}

// validateAndCompileRules validates and compiles an operator-supplied config.
// It uses the full validator, which loads the TLS material the config names.
func validateAndCompileRules(cfg *config.Config) ([]*filter.CompiledRule, error) {
	return validateAndCompileRulesWith(cfg, validateConfig)
}

// validateAndCompileRulesStructural is validateAndCompileRules for a candidate
// config supplied by a remote caller. Every check that does not touch the
// filesystem still runs; the TLS material named by listen.tls is never opened,
// so the admin API's POST /validate cannot be used to probe host paths. See
// config.ValidateStructural.
func validateAndCompileRulesStructural(cfg *config.Config) ([]*filter.CompiledRule, error) {
	return validateAndCompileRulesWith(cfg, validateConfigStructural)
}

func validateAndCompileRulesWith(cfg *config.Config, validate func(*config.Config) error) ([]*filter.CompiledRule, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}

	compiled, err := compileConfiguredRules(cfg.Rules)
	if err != nil {
		return nil, err
	}

	if err := validateBodyBlindWriteRules(cfg, compiled); err != nil {
		return nil, err
	}
	if err := validateReadExfiltrationRules(cfg, compiled); err != nil {
		return nil, err
	}
	if err := validateBuildkitTunnelRules(cfg, compiled); err != nil {
		return nil, err
	}
	if _, err := compileClientProfiles(cfg); err != nil {
		return nil, err
	}

	return compiled, nil
}

func compileConfiguredRules(rules []config.RuleConfig) ([]*filter.CompiledRule, error) {
	compiled := make([]*filter.CompiledRule, 0, len(rules))
	for i, rule := range rules {
		spec := filter.Rule{
			Methods:   splitMethods(rule.Match.Method),
			Pattern:   rule.Match.Path,
			Action:    ruleFilterAction(rule.Action),
			Hold:      rule.Action == config.RuleActionHold,
			Reason:    rule.Reason,
			Index:     i,
			Query:     rule.Match.Query,
			QueryKeys: rule.Match.QueryKeys,
			Body:      rule.Match.Body,
			OverLimit: rule.OverLimit.ToFilter(),
		}

		compiledRule, err := compileFilterRule(spec)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		compiled = append(compiled, compiledRule)
	}
	return compiled, nil
}

// ruleFilterAction maps a configured action to the filter's binary Action. A
// hold rule compiles to a deny carrying CompiledRule.Hold, so anything that
// does not know about holds reads it as a deny.
func ruleFilterAction(action string) filter.Action {
	if action == config.RuleActionHold {
		return filter.ActionDeny
	}
	return filter.Action(action)
}

// holdProjectedRules reads every hold rule as an allow rule, in both the
// configured and the compiled list. The static exposure checks use it, so
// anything an operator can approve must already be something they were
// allowed to configure as allow.
func holdProjectedRules(configured []config.RuleConfig, compiled []*filter.CompiledRule) ([]config.RuleConfig, []*filter.CompiledRule) {
	projected := make([]config.RuleConfig, len(configured))
	for i, rule := range configured {
		if rule.Action == config.RuleActionHold {
			rule.Action = string(filter.ActionAllow)
		}
		projected[i] = rule
	}
	return projected, filter.ProjectHoldToAllow(compiled)
}

func splitMethods(methods string) []string {
	parts := strings.Split(methods, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		result = append(result, trimmed)
	}
	return result
}

func validateBodyBlindWriteRules(cfg *config.Config, compiled []*filter.CompiledRule) error {
	return validateBodyBlindWriteRulesForPolicy("", cfg.InsecureAllowBodyBlindWrites, cfg.RequestBody, cfg.Rules, compiled)
}

func validateReadExfiltrationRules(cfg *config.Config, compiled []*filter.CompiledRule) error {
	return validateReadExfiltrationRulesForPolicy("", cfg.InsecureAllowReadExfiltration, cfg.Rules, compiled)
}

func validateBuildkitTunnelRules(cfg *config.Config, compiled []*filter.CompiledRule) error {
	//nolint:staticcheck // SA1019: deprecated flag still needs validating for as long as it stays functional
	return validateBuildkitTunnelRulesForPolicy("", cfg.InsecureAcceptOpaqueBuildkitTunnels, cfg.RequestBody.Buildkit.ToPolicy(cfg.RequestBody.Build).Configured(), compatBuildkitTunnelOrigin(cfg), compiled)
}

// compatBuildkitTunnelOrigin returns the clause that replaces the generic
// cure in a top-level tunnel refusal when the rules being refused were
// synthesized from Tecnativa env vars rather than written by the operator.
//
// Without it the message tells an operator who has migrated to
// request_body.buildkit to "configure request_body.buildkit", because it
// cannot see that the rule under it came from GRPC=1 or SESSION=1 and that
// their policy sits on a client profile. It also has to stop offering the
// acknowledgment, which is a dead end here: ApplyCompat only leaves the flag
// unset when a mediation policy exists somewhere, and that policy is exactly
// what validateBuildkitAckMutualExclusion rejects the flag against, so
// setting it trades this error for that one.
//
// Returns "" for hand-written rules, which keep the original message.
func compatBuildkitTunnelOrigin(cfg *config.Config) string {
	if !cfg.HasCompatGeneratedRules() {
		return ""
	}

	const cure = "configure request_body.buildkit at the top level so those rules are mediated too, or unset GRPC and SESSION"

	if profileConfiguresBuildkitMediation(cfg) {
		return "these rules came from the GRPC/SESSION Tecnativa compat env vars rather than the config file, and compat did not set " +
			"insecure_accept_opaque_buildkit_tunnels because a client profile configures request_body.buildkit and the two are " +
			"mutually exclusive — a profile policy cannot mediate top-level rules, which apply to every client that matches no " +
			"profile, so " + cure
	}

	return "these rules came from the GRPC/SESSION Tecnativa compat env vars rather than the config file, so " + cure
}

// profileConfiguresBuildkitMediation reports whether any client profile
// carries a request_body.buildkit policy. Deliberately NOT reused as an
// admission input: a profile's policy mediates that profile's own rules only,
// so letting it admit the top-level tunnel rules would open an uninspected
// tunnel for every client the profile does not match.
func profileConfiguresBuildkitMediation(cfg *config.Config) bool {
	for _, profile := range cfg.Clients.Profiles {
		if profile.RequestBody.Buildkit.ToPolicy(profile.RequestBody.Build).Configured() {
			return true
		}
	}
	return false
}

func validateBodyBlindWriteRulesForPolicy(scope string, insecure bool, requestBody config.RequestBodyConfig, configured []config.RuleConfig, compiled []*filter.CompiledRule) error {
	if insecure {
		return nil
	}

	exposed := allowedBodySensitiveWriteEndpoints(requestBody, configured, compiled)
	if len(exposed) == 0 {
		return nil
	}

	if scope == "" {
		return fmt.Errorf(
			"rules allow body-sensitive write endpoints without request body inspection; set insecure_allow_body_blind_writes=true to acknowledge this risk: %s",
			strings.Join(exposed, ", "),
		)
	}

	return fmt.Errorf(
		"client profile %q allows body-sensitive write endpoints without request body inspection; set the top-level insecure_allow_body_blind_writes=true to acknowledge this risk (it is a global setting, not per-profile): %s",
		scope,
		strings.Join(exposed, ", "),
	)
}

func validateReadExfiltrationRulesForPolicy(scope string, insecure bool, configured []config.RuleConfig, compiled []*filter.CompiledRule) error {
	if insecure {
		return nil
	}

	exposed := allowedSensitiveExfilEndpoints(configured, compiled)
	if len(exposed) == 0 {
		return nil
	}

	if scope == "" {
		return fmt.Errorf(
			"rules allow raw archive/export, process-list, log/attach streaming, checkpoint export, container rootfs mount, daemon debug/profiling, or registry push endpoints "+
				"(these can exfiltrate container files, container memory, images, plugins, process arguments, environment variables, secrets, and daemon-host filesystem paths); "+
				"either tighten the allow rules to omit these paths or set "+
				"insecure_allow_read_exfiltration: true to acknowledge the risk. "+
				"Exposed endpoints: %s",
			strings.Join(exposed, ", "),
		)
	}

	return fmt.Errorf(
		"client profile %q allows raw archive/export, process-list, log/attach streaming, checkpoint export, container rootfs mount, daemon debug/profiling, or registry push endpoints "+
			"(these can exfiltrate container files, container memory, images, plugins, process arguments, environment variables, secrets, and daemon-host filesystem paths); "+
			"either tighten the profile's allow rules to omit these paths or set the "+
			"top-level insecure_allow_read_exfiltration: true to acknowledge the risk "+
			"(it is a global setting, not per-profile). "+
			"Exposed endpoints: %s",
		scope,
		strings.Join(exposed, ", "),
	)
}

// validateBuildkitTunnelRulesForPolicy admits a rule allowing the opaque
// BuildKit tunnel endpoints when EITHER the wholesale
// insecure_accept_opaque_buildkit_tunnels acknowledgment is set OR
// buildkitConfigured is true — i.e. request_body.buildkit
// (config.BuildkitRequestBodyConfig, translated via
// buildkitproxy.Policy.Configured) is configured for this scope. The two
// are mutually exclusive by construction (see
// validateBuildkitAckMutualExclusion in the config package), so in practice
// exactly one of these two conditions can ever be true for a given scope —
// this function does not need to (and does not) re-check that invariant.
//
// IMPORTANT — this function governs STARTUP admission only, i.e. whether
// sockguard refuses to boot at all. What actually happens to a /session or
// /grpc request at request time depends on which of the two conditions above
// admitted the rule, enforced by the filter inspector + mediator pair
// (filter.buildkitPolicy.inspect in buildkit.go, and cmd/serve.go's
// withBuildkitMediator): when request_body.buildkit IS configured for the
// resolved policy, withBuildkitMediator hands POST /session and POST /grpc to
// internal/buildkitproxy.Mediator, which terminates the h2c tunnel and
// enforces buildkitproxy.Classify + Policy.Allowed per gRPC method — the
// literal /moby.buildkit.v1.Control/<Method> probe path stays hard-denied by
// the filter inspector regardless of PolicyConfig.Buildkit.TunnelConfigured
// (see buildkit.go's inspect doc comment for why: it carries no upgrade for
// any mediator to terminate). When request_body.buildkit is NOT configured —
// the insecure_accept_opaque_buildkit_tunnels path — withBuildkitMediator is
// a no-op and the request falls through to the plain ReverseProxy exactly as
// it did pre-#185; that flag's meaning and denial message below are
// unchanged.
func validateBuildkitTunnelRulesForPolicy(scope string, insecure, buildkitConfigured bool, compatOrigin string, compiled []*filter.CompiledRule) error {
	if insecure || buildkitConfigured {
		return nil
	}

	exposed := allowedBuildkitTunnelEndpoints(compiled)
	if len(exposed) == 0 {
		return nil
	}

	if scope == "" {
		if compatOrigin != "" {
			return fmt.Errorf(
				"rules allow the opaque BuildKit session/gRPC tunnel (POST /session, POST /grpc, or a moby.buildkit.v1.Control method path) — "+
					"these streams carry secrets, SSH agent forwarding, and file sync that sockguard cannot inspect or bound once opened; %s: %s",
				compatOrigin,
				strings.Join(exposed, ", "),
			)
		}
		return fmt.Errorf(
			"rules allow the opaque BuildKit session/gRPC tunnel (POST /session, POST /grpc, or a moby.buildkit.v1.Control method path) — "+
				"these streams carry secrets, SSH agent forwarding, and file sync that sockguard cannot inspect or bound once opened; "+
				"set insecure_accept_opaque_buildkit_tunnels=true to acknowledge this risk, or configure request_body.buildkit (issue #185) "+
				"to admit them under sockguard's BuildKit gRPC mediation policy instead: %s",
			strings.Join(exposed, ", "),
		)
	}

	return fmt.Errorf(
		"client profile %q allows the opaque BuildKit session/gRPC tunnel (POST /session, POST /grpc, or a moby.buildkit.v1.Control method path); "+
			"set the top-level insecure_accept_opaque_buildkit_tunnels=true to acknowledge this risk (it is a global setting, not per-profile), "+
			"or configure this profile's request_body.buildkit (issue #185) to admit them under sockguard's BuildKit gRPC mediation policy instead: %s",
		scope,
		strings.Join(exposed, ", "),
	)
}

func allowedBuildkitTunnelEndpoints(compiled []*filter.CompiledRule) []string {
	compiled = filter.ProjectHoldToAllow(compiled)
	allowed := make([]string, 0, len(buildkitTunnelEndpoints))
	for _, endpoint := range buildkitTunnelEndpoints {
		req := &http.Request{Method: endpoint.method, URL: &url.URL{Path: endpoint.path}}
		action, _, _ := filter.EvaluateStatic(compiled, req)
		if action != filter.ActionAllow {
			continue
		}
		allowed = append(allowed, endpoint.method+" "+endpoint.path)
	}
	return allowed
}

func allowedBodySensitiveWriteEndpoints(requestBody config.RequestBodyConfig, configured []config.RuleConfig, compiled []*filter.CompiledRule) []string {
	configured, compiled = holdProjectedRules(configured, compiled)
	allowed := make([]string, 0, len(bodySensitiveWriteEndpoints))
	for _, endpoint := range bodySensitiveWriteEndpoints {
		if bodyInspectionConfiguredForEndpoint(requestBody, endpoint) {
			continue
		}
		for _, path := range allowedCatalogPaths(endpoint.method, endpoint.path, endpoint.identifierShape, endpoint.exclusions, configured, compiled) {
			allowed = append(allowed, endpoint.method+" "+path)
		}
	}
	return allowed
}

func allowedCatalogPaths(method, catalogPath string, identifierShape catalogIdentifierShape, exclusions []catalogPathExclusion, sourceRules []config.RuleConfig, compiledRules []*filter.CompiledRule) []string {
	// Preserve the stable catalog spelling when its representative route is
	// itself exposed. Exact reachability is only needed when ordered rules
	// shadow that representative but may leave another identifier reachable.
	if policyAllowsPath(method, catalogPath, compiledRules) {
		return []string{catalogPath}
	}

	witness, result := firstAllowedCatalogPath(method, catalogPath, identifierShape, exclusions, sourceRules)
	switch result {
	case catalogReachable:
		// Verify the automaton witness through the production evaluator. Any
		// future matcher-dialect drift fails closed instead of hiding exposure.
		if policyAllowsPath(method, witness, compiledRules) {
			return []string{witness}
		}
		// The witness did not survive the evaluator, so the endpoint is
		// reported conservatively under its catalog spelling rather than as a
		// path. Every concrete path this function returns is evaluator-
		// confirmed; a returned catalog spelling is either allowed outright
		// (the fast path above) or a conservative stand-in. The
		// read-exfiltration warning says so, because it is the one caller that
		// reports rather than refuses.
		return []string{catalogPath}
	case catalogReachabilityIndeterminate:
		return []string{catalogPath}
	default:
		return nil
	}
}

func policyAllowsPath(method, path string, compiledRules []*filter.CompiledRule) bool {
	req := &http.Request{Method: method, URL: &url.URL{Path: path}}
	// A path probe carries no query, so a query-constrained allow is read as
	// reachable (EvaluateStatic) rather than as absent.
	action, _, _ := filter.EvaluateStatic(compiledRules, req)
	return action == filter.ActionAllow
}

func allowedSensitiveExfilEndpoints(configured []config.RuleConfig, compiled []*filter.CompiledRule) []string {
	configured, compiled = holdProjectedRules(configured, compiled)
	allowed := make([]string, 0, len(sensitiveExfilEndpoints))
	for _, endpoint := range sensitiveExfilEndpoints {
		for _, path := range allowedCatalogPaths(endpoint.method, endpoint.path, endpoint.identifierShape, endpoint.exclusions, configured, compiled) {
			allowed = append(allowed, endpoint.method+" "+path)
		}
	}
	return allowed
}

// allowedSensitiveExfilEndpointsByProfile probes each named client profile's
// configured and compiled rule sets for the endpoints
// allowedSensitiveExfilEndpoints checks, returning
// "<profile>: <METHOD> <path>" entries.
//
// The acknowledgment is global but profile rules are evaluated in place of the
// top-level set, so a profile can be the only reason
// insecure_allow_read_exfiltration has to be set. The per-profile refusal in
// validateReadExfiltrationRulesForPolicy never fires once the acknowledgment
// is present, which leaves the profile's exposure unreported everywhere else.
//
// Profile names come from a map, so they are sorted before the walk; within a
// profile the entries keep sensitiveExfilEndpoints' declaration order. The
// result is therefore stable across runs, which a log field has to be.
func allowedSensitiveExfilEndpointsByProfile(configured []config.ClientProfileConfig, profiles map[string]filter.Policy) []string {
	configuredByName := make(map[string][]config.RuleConfig, len(configured))
	for _, profile := range configured {
		configuredByName[profile.Name] = profile.Rules
	}

	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	exposed := make([]string, 0, len(names))
	for _, name := range names {
		for _, endpoint := range allowedSensitiveExfilEndpoints(configuredByName[name], profiles[name].Rules) {
			exposed = append(exposed, name+": "+endpoint)
		}
	}
	return exposed
}

func bodyInspectionConfiguredForEndpoint(requestBody config.RequestBodyConfig, endpoint bodySensitiveWriteEndpoint) bool {
	switch endpoint.path {
	case "/containers/sockguard-test/exec", "/exec/sockguard-test/start",
		"/libpod/containers/sockguard-test/exec", "/libpod/exec/sockguard-test/start":
		// Shared request_body.exec config covers both the Docker-compat and
		// libpod exec paths (#148 design doc decision C3) — same field,
		// same condition.
		return len(requestBody.Exec.AllowedCommands) > 0
	case "/containers/sockguard-test/update", "/containers/sockguard-test/archive", "/images/create", "/images/load", "/build", "/libpod/build":
		return true
	case "/volumes/create", "/networks/create", "/networks/sockguard-test/connect", "/networks/sockguard-test/disconnect", "/secrets/create", "/configs/create", "/services/create", "/services/sockguard-test/update", "/swarm/init", "/plugins/pull", "/plugins/sockguard-test/upgrade":
		return true
	case "/volumes/sockguard-test":
		// PUT /volumes/{name}, the Swarm cluster-volume update, on the same
		// terms as its create sibling above: request_body.volume's
		// allow_cluster_volume_secrets and allow_cluster_volume_updates are
		// plain booleans that both default false, so the inspector denies
		// every ClusterVolumeSpec field out of the box whether or not the
		// operator has configured anything.
		return true
	case "/swarm/join":
		return len(requestBody.Swarm.AllowedJoinRemoteAddrs) > 0
	case "/swarm/update", "/swarm/unlock", "/nodes/sockguard-test/update":
		return true
	case "/plugins/sockguard-test/set":
		return len(requestBody.Plugin.AllowedSetEnvPrefixes) > 0
	case "/plugins/create":
		return true
	case "/libpod/containers/create":
		return true
	case "/libpod/containers/sockguard-test/archive", "/libpod/containers/sockguard-test/update":
		// Both share their Docker-compat twin's config block and its
		// fail-closed defaults, so they are covered on exactly the terms the
		// "/containers/sockguard-test/update", "/containers/sockguard-test/archive"
		// case above is covered on: container_archive's target-path,
		// setuid, device-node and escaping-link checks apply verbatim
		// (Podman runs one compat.Archive handler for both spellings), and
		// container_update's allow_* gates are enforced against libpod's own
		// body and query shape by containerUpdatePolicy.inspectLibpod.
		return true
	case "/libpod/pods/create", "/libpod/volumes/create", "/libpod/networks/create", "/libpod/networks/sockguard-test/connect", "/libpod/networks/sockguard-test/disconnect", "/libpod/networks/sockguard-test/update", "/libpod/secrets/create", "/libpod/images/pull", "/libpod/images/load", "/libpod/images/import":
		// libpod_pod_create/libpod_volume/libpod_network/libpod_secret gates
		// are all plain booleans/allowlists with real fail-closed defaults —
		// none of them read insecure_allow_body_blind_writes the way exec
		// does — so, like the Docker-compat entries above, the built-in
		// inspector always provides real protection independent of whether
		// the operator has customized it. #148. POST /libpod/images/pull
		// joins them on the same terms: it reuses request_body.image_pull,
		// whose allow_official-only default already denies a pull from any
		// non-Docker-Hub-official registry, exactly as it does for the
		// Docker-compat /images/create entry above. So do
		// POST /libpod/images/load, which carries the same archive body the
		// /images/load entry above is inspected on and is read by the same
		// imageLoadPolicy, and POST /libpod/images/import, which is gated by
		// request_body.image_pull.allow_imports — false by default, and the
		// same flag that already gates the Docker-compat fromSrc import. The
		// libpod network connect/disconnect entries reuse
		// request_body.libpod_network, whose allow_endpoint_config and
		// allow_disconnect_force both default false, matching the
		// Docker-compat /networks/*/connect and /networks/*/disconnect
		// entries above. /libpod/networks/*/update joins them on the same
		// terms via allow_dns_servers, also default false; it has no
		// Docker-compat entry to match because the Engine API has no
		// network-update route.
		return true
	// /libpod/play/kube, /libpod/kube/play, /libpod/kube/apply,
	// /libpod/manifests/*, /libpod/local/build, /libpod/local/images/load,
	// /libpod/images/scp/*, and /libpod/containers/*/restore deliberately have
	// NO case here. The kube/manifest set is deferred by #148 design decision
	// C2; the rest accepts a daemon-host path, an SSH destination, or an opaque
	// CRIU checkpoint archive that sockguard cannot inspect. They fall through
	// to `default: false` and require insecure_allow_body_blind_writes.
	default:
		return false
	}
}

// compileRequestBodyPolicy combines the selected body scope with settings
// that apply to every scope, including when match runs without a daemon.
func compileRequestBodyPolicy(cfg *config.Config, body config.RequestBodyConfig) filter.PolicyConfig {
	policy := body.ToFilterOptions()
	policy.Exec.AllowBlindWrites = cfg.InsecureAllowBodyBlindWrites
	policy.Build.AllowBlindWrites = cfg.InsecureAllowBodyBlindWrites
	policy.ImageLoad.AllowBlindWrites = cfg.InsecureAllowBodyBlindWrites
	policy.ContainerUpdate.AllowBlindWrites = cfg.InsecureAllowBodyBlindWrites
	if cfg.OwnershipActive() {
		policy.ImageLoad.OwnerLabelKey = cfg.Ownership.LabelKey
		if policy.ImageLoad.OwnerLabelKey == "" {
			policy.ImageLoad.OwnerLabelKey = ownership.DefaultLabelKey
		}
	}
	return policy
}

func compileClientProfiles(cfg *config.Config) (map[string]filter.Policy, error) {
	profiles := make(map[string]filter.Policy, len(cfg.Clients.Profiles))
	for _, profile := range cfg.Clients.Profiles {
		compiledRules, err := compileConfiguredRules(profile.Rules)
		if err != nil {
			return nil, fmt.Errorf("client profile %q: %w", profile.Name, err)
		}
		if err := validateBodyBlindWriteRulesForPolicy(profile.Name, cfg.InsecureAllowBodyBlindWrites, profile.RequestBody, profile.Rules, compiledRules); err != nil {
			return nil, err
		}
		if err := validateReadExfiltrationRulesForPolicy(profile.Name, cfg.InsecureAllowReadExfiltration, profile.Rules, compiledRules); err != nil {
			return nil, err
		}
		//nolint:staticcheck // SA1019: deprecated flag still needs validating for as long as it stays functional
		// No compat origin for a profile: ApplyCompat only ever replaces the
		// top-level ruleset, so a profile's rules are always the operator's own.
		if err := validateBuildkitTunnelRulesForPolicy(profile.Name, cfg.InsecureAcceptOpaqueBuildkitTunnels, profile.RequestBody.Buildkit.ToPolicy(profile.RequestBody.Build).Configured(), "", compiledRules); err != nil {
			return nil, err
		}
		policy := compileRequestBodyPolicy(cfg, profile.RequestBody)
		policy.DenyResponseVerbosity = filter.ParseDenyResponseVerbosity(denyVerbosityFor(cfg, profile))
		profiles[profile.Name] = filter.Policy{
			Rules:        compiledRules,
			PolicyConfig: policy,
		}
	}
	return profiles, nil
}
