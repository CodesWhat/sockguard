package config

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/bytesize"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// HardenedListenSocketMode is the only supported unix-socket permission mode
// (string form, as it appears in YAML).
const HardenedListenSocketMode = "0600"

// HardenedListenSocketFileMode is the os.FileMode equivalent of
// HardenedListenSocketMode, exported so listener creation paths derive the
// umask from a single source of truth.
const HardenedListenSocketFileMode = os.FileMode(0o600)

// GroupReadableListenSocketMode is the second (and only other) unix-socket
// permission mode a listener may opt into, in addition to
// HardenedListenSocketMode. It requires an explicit SocketGID — see
// validateSocketOwnership — so a group-shared socket is always an
// affirmative, per-listener operator choice rather than a default.
const GroupReadableListenSocketMode = "0660"

// GroupReadableListenSocketFileMode is the os.FileMode equivalent of
// GroupReadableListenSocketMode.
const GroupReadableListenSocketFileMode = os.FileMode(0o660)

// Multi-listener (#149) naming/scoping constants.
const (
	// DefaultListenerName is the synthetic name given to the legacy
	// Config.Listen block when EffectiveListeners synthesizes it into a
	// single-entry list.
	DefaultListenerName = "default"
	// AdminListenerName is reserved: no entry in Config.Listeners may use
	// this name, so Admin.MountOn's namespace (main listener names) can
	// never collide with the dedicated admin listener.
	AdminListenerName = "admin"
	// WildcardProfile, as the sole element of a ListenerConfig's
	// AllowedProfiles, preserves the legacy "every profile admitted"
	// behavior. It cannot be combined with concrete profile names and is a
	// reserved profile name (clients.profiles entries may not use it).
	WildcardProfile = "*"
	// AnonymousProfile is the accounting key the rate limiter gives a request
	// that matched no client profile (ratelimit.AnonymousClientID). It is a
	// reserved profile name: a profile configured under it would share its rate
	// and concurrency budgets, and its priority tier, with every unassigned
	// caller.
	AnonymousProfile = "_anonymous"
	// MaxListeners bounds Config.Listeners: a small, operator-authored cap
	// that keeps validation's all-pairs uniqueness check, metrics
	// cardinality, and log/health fan-out proportionate.
	MaxListeners = 32
)

// ListenerNamePattern is the validation regex for ListenerConfig.Name:
// lowercase alphanumeric plus hyphen, starting with a letter, up to 63
// characters — safe to use unescaped as a Prometheus label value, a log
// field, and a reload-diff key.
var listenerNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ValidListenerName reports whether name matches ListenerNamePattern.
func ValidListenerName(name string) bool {
	return listenerNamePattern.MatchString(name)
}

// EffectiveListeners is the single read path every downstream consumer
// (validation, serve wiring, reload diff, banner, metrics, audit) must use
// instead of reading Config.Listen or Config.Listeners directly. When
// Listeners is empty it synthesizes the legacy Listen block into a
// single-entry list named DefaultListenerName with AllowedProfiles
// [WildcardProfile] — byte-for-byte equivalent to today's global behavior —
// so every config that sets only listen: continues to behave identically.
func (c *Config) EffectiveListeners() []ListenerConfig {
	if len(c.Listeners) > 0 {
		return c.Listeners
	}
	return []ListenerConfig{{
		Name:            DefaultListenerName,
		ListenConfig:    c.Listen,
		AllowedProfiles: []string{WildcardProfile},
	}}
}

// Wildcard reports whether l's AllowedProfiles is exactly [WildcardProfile],
// i.e. this listener admits every resolved profile (and the unprofiled
// default-policy path), matching legacy single-listener behavior.
func (l ListenerConfig) Wildcard() bool {
	return len(l.AllowedProfiles) == 1 && l.AllowedProfiles[0] == WildcardProfile
}

// Config represents the sockguard configuration.
type Config struct {
	Listen                        ListenConfig       `mapstructure:"listen"`
	Listeners                     []ListenerConfig   `mapstructure:"listeners"`
	Server                        ServerConfig       `mapstructure:"server"`
	Upstream                      UpstreamConfig     `mapstructure:"upstream"`
	Log                           LogConfig          `mapstructure:"log"`
	Response                      ResponseConfig     `mapstructure:"response"`
	RequestBody                   RequestBodyConfig  `mapstructure:"request_body"`
	Clients                       ClientsConfig      `mapstructure:"clients"`
	Ownership                     OwnershipConfig    `mapstructure:"ownership"`
	Health                        HealthConfig       `mapstructure:"health"`
	Metrics                       MetricsConfig      `mapstructure:"metrics"`
	OTLP                          OTLPConfig         `mapstructure:"otlp"`
	ExecSessions                  ExecSessionsConfig `mapstructure:"exec_sessions"`
	Admin                         AdminConfig        `mapstructure:"admin"`
	Approvals                     ApprovalsConfig    `mapstructure:"approvals"`
	Reload                        ReloadConfig       `mapstructure:"reload"`
	PolicyBundle                  PolicyBundleConfig `mapstructure:"policy_bundle"`
	Mutations                     MutationsConfig    `mapstructure:"mutations"`
	Rules                         []RuleConfig       `mapstructure:"rules"`
	InsecureAllowBodyBlindWrites  bool               `mapstructure:"insecure_allow_body_blind_writes"`
	InsecureAllowReadExfiltration bool               `mapstructure:"insecure_allow_read_exfiltration"`

	// fileNotFound is set by a load that found no file at its path and fell
	// back to the built-in defaults.
	fileNotFound bool

	// explicitLegacyListen records whether the legacy listen.* fields were
	// set explicitly — a YAML key, a SOCKGUARD_LISTEN_* environment
	// variable, or the --listen-socket CLI flag — as opposed to left at
	// their zero/default value. It is populated by Load/LoadBytes (via a
	// provenance-only Viper pass) and by applyFlagOverrides in
	// internal/cmd, and consulted by validateListeners to detect the
	// "both listen and listeners configured" ambiguity (#149). Unexported
	// so it never round-trips through mapstructure/YAML/JSON; a Config
	// built directly (most tests) simply reads as "not explicit", which
	// only matters once Listeners is also non-empty.
	explicitLegacyListen bool

	// explicitNetworkEndpointConfig records whether
	// request_body.network.endpoint_config was set explicitly — a YAML key
	// or a matching SOCKGUARD_REQUEST_BODY_NETWORK_ENDPOINT_CONFIG_*
	// environment variable — as opposed to left at its defaulted value
	// (EndpointConfigRequestBodyConfig.AllowAliases defaults to true, so the
	// merged struct is never the Go zero value even when the operator never
	// wrote the block — see EndpointConfigRequestBodyConfig's doc comment).
	// Populated by Load/LoadBytes via a provenance-only Viper pass mirroring
	// explicitLegacyListen, and consulted by validateNetworkEndpointConfig
	// to reject request_body.network.allow_endpoint_config: true combined
	// with an explicit endpoint_config block (#186). Unexported so it never
	// round-trips through mapstructure/YAML/JSON.
	explicitNetworkEndpointConfig bool

	// explicitLibpodNetworkEndpointConfig is explicitNetworkEndpointConfig's
	// counterpart for request_body.libpod_network.endpoint_config, which
	// gates POST /libpod/networks/{name}/connect. Both groups carry the same
	// block and the same mutual-exclusion rule, so both need the same
	// provenance signal; tracking only the Docker one meant an operator who
	// wrote both keys under libpod_network got silence where the Docker
	// spelling gave them an error.
	explicitLibpodNetworkEndpointConfig bool

	// compatGeneratedRules records that ApplyCompat replaced Rules with the
	// ruleset it synthesized from Tecnativa env vars. Same shape and the same
	// reason as the two explicit* flags above: a validation message that has
	// to name where a setting came from cannot ask the operator's config file,
	// because the rules it is refusing are not in it. Read through
	// HasCompatGeneratedRules; unexported so no YAML or env input can forge it.
	compatGeneratedRules bool

	// InsecureAcceptOpaqueBuildkitTunnels acknowledges opening POST /session,
	// POST /grpc, or a direct BuildKit Control-service method path. Both
	// endpoints are unversioned opaque hijacked streams: dockerd's embedded
	// BuildKit frontend/session bridge, still used by current Buildx (0.39.1)
	// even though Engine API 1.53 deprecated them. Unlike the bounded exec
	// escape hatch InsecureAllowBodyBlindWrites covers, these streams carry
	// secrets, SSH agent forwarding, and arbitrary file sync with no request
	// body sockguard can inspect or bound — so they get their own dedicated
	// acknowledgment rather than folding into insecure_allow_body_blind_writes.
	// Default false: a rule admitting either endpoint fails startup unless this
	// is set. Tecnativa GRPC=1/SESSION=1 compat vars still work (see
	// ApplyCompat) but log a deprecation warning naming this key. A single
	// global setting, not per-profile — see cmd/rules.go.
	//
	// Deprecated: request_body.buildkit (issue #185) now mediates both
	// endpoints with full per-message inspection instead of admitting them
	// wholesale. This flag stays functional — existing configs keep working —
	// but setting it to true logs a startup deprecation warning
	// (cmd/serve.go's warnIfOpaqueBuildkitTunnelDeprecated) steering operators
	// toward request_body.buildkit, and it will be removed in a future major
	// release. The two are mutually exclusive (see
	// validateBuildkitAckMutualExclusion in validate.go), so the warning only
	// ever fires for a config using this flag on its own.
	InsecureAcceptOpaqueBuildkitTunnels bool `mapstructure:"insecure_accept_opaque_buildkit_tunnels"`
}

// HasCompatGeneratedRules reports whether Rules were synthesized by
// ApplyCompat rather than read from the config file. cmd/rules.go uses it to
// tell an operator that the rule tripping a startup refusal came from a
// Tecnativa env var, which is the difference between an error they can act on
// and one that points at a file where the rule does not appear.
func (c *Config) HasCompatGeneratedRules() bool {
	return c.compatGeneratedRules
}

// MarkLegacyListenExplicit records that the legacy listen.* block was set
// through a channel Load's provenance pass cannot see — currently the
// --listen-socket CLI flag, which is applied to an already-loaded Config in
// internal/cmd. Safe to call unconditionally; it only ever turns the flag on.
func (c *Config) MarkLegacyListenExplicit() {
	c.explicitLegacyListen = true
}

// ExplicitLegacyListen reports whether the legacy listen.* block was set
// explicitly, for tests and validation.
func (c *Config) ExplicitLegacyListen() bool {
	return c.explicitLegacyListen
}

// ExplicitNetworkEndpointConfig reports whether
// request_body.network.endpoint_config was set explicitly, for tests and
// validation (#186's allow_endpoint_config/endpoint_config mutual-exclusion
// check — see validateNetworkEndpointConfig).
func (c *Config) ExplicitNetworkEndpointConfig() bool {
	return c.explicitNetworkEndpointConfig
}

// ExplicitLibpodNetworkEndpointConfig reports whether
// request_body.libpod_network.endpoint_config was set explicitly, for tests
// and validation — the libpod half of the same mutual-exclusion check.
func (c *Config) ExplicitLibpodNetworkEndpointConfig() bool {
	return c.explicitLibpodNetworkEndpointConfig
}

// ListenConfig configures a single proxy listener (unix socket or TCP).
type ListenConfig struct {
	Socket     string `mapstructure:"socket"`
	SocketMode string `mapstructure:"socket_mode"`
	Address    string `mapstructure:"address"`
	// InsecureAllowPlainTCP opts a non-loopback TCP listener into unencrypted
	// transport. A non-loopback plaintext listener requires this AND
	// InsecureAllowUnauthenticatedClients — two deliberate acknowledgments so
	// the dangerous mode cannot be reached by a single fat-fingered flag.
	InsecureAllowPlainTCP bool `mapstructure:"insecure_allow_plain_tcp"`
	// InsecureAllowUnauthenticatedClients is the second acknowledgment a
	// non-loopback plaintext listener requires: without mutual TLS any host
	// that can reach the port can impersonate a client.
	InsecureAllowUnauthenticatedClients bool            `mapstructure:"insecure_allow_unauthenticated_clients"`
	TLS                                 ListenTLSConfig `mapstructure:"tls"`
	// SocketUID and SocketGID optionally chown a freshly created unix socket
	// after bind. Pointers distinguish "omitted" from UID/GID 0. Only
	// meaningful when Socket is set. Combined with SocketMode they gate the
	// 0600 (default, no explicit ownership required) vs 0660 (requires
	// SocketGID) posture — see validateSocketOwnership.
	SocketUID *int `mapstructure:"socket_uid"`
	SocketGID *int `mapstructure:"socket_gid"`
	// HeaderCredentials sets how this listener treats the
	// X-Sockguard-Credential header: "optional" (the default, also written
	// as "") selects a client profile from a presented credential and falls
	// back to the other selectors when none is presented; "required" denies a
	// request that presents none and consults no other selector for it.
	// Meaningful only when clients.header_credential_profiles is set, and
	// reload-immutable like the rest of the listener.
	HeaderCredentials string `mapstructure:"header_credentials"`
}

// Values of ListenConfig.HeaderCredentials.
const (
	HeaderCredentialsOptional = "optional"
	HeaderCredentialsRequired = "required"
)

// RequiresHeaderCredentials reports whether this listener denies requests that
// present no header credential.
func (l ListenConfig) RequiresHeaderCredentials() bool {
	return l.HeaderCredentials == HeaderCredentialsRequired
}

// AcceptsHeaderCredentials reports whether a header credential presented on
// this listener can be honored: a unix socket, or TCP with TLS. A credential is
// a bearer secret, so plaintext TCP never accepts one, loopback included.
func (l ListenConfig) AcceptsHeaderCredentials() bool {
	return l.Socket != "" || l.TLS.Complete()
}

// ListenerConfig is one entry in Config.Listeners: a named, independently
// scoped main (Docker-API) listener. See Config.EffectiveListeners.
type ListenerConfig struct {
	// Name identifies the listener for logs, metrics, health, audit, and
	// reload diagnostics. Must match ListenerNamePattern, be unique within
	// Listeners, and must not be AdminListenerName ("admin").
	Name         string `mapstructure:"name"`
	ListenConfig `mapstructure:",squash"`
	// AllowedProfiles scopes this listener to a subset of clients.profiles.
	// Required and non-empty on every explicit entry. The single-element
	// list [WildcardProfile] ("*") preserves the legacy global behavior:
	// every resolved profile, plus the unprofiled/default-policy path, is
	// admitted. A concrete list is an admission gate evaluated AFTER normal
	// profile resolution (certificate > unix peer > source IP > default):
	// an otherwise-valid client resolved to a profile outside this list is
	// denied with reason listener_profile_not_allowed, never retried
	// against a weaker selector.
	AllowedProfiles []string `mapstructure:"allowed_profiles"`
}

// ListenTLSConfig configures mutual TLS for TCP listeners.
type ListenTLSConfig struct {
	CertFile            string   `mapstructure:"cert_file"`
	KeyFile             string   `mapstructure:"key_file"`
	ClientCAFile        string   `mapstructure:"client_ca_file"`
	CommonNames         []string `mapstructure:"common_names"`
	DNSNames            []string `mapstructure:"dns_names"`
	IPAddresses         []string `mapstructure:"ip_addresses"`
	URISANs             []string `mapstructure:"uri_sans"`
	PublicKeySHA256Pins []string `mapstructure:"public_key_sha256_pins"`
}

// ServerConfig configures process-lifecycle behavior shared by every
// listener sockguard binds, as distinct from ListenConfig/ListenerConfig,
// which configure a single listener's bind address and transport.
type ServerConfig struct {
	// ShutdownGrace bounds how long sockguard waits for in-flight requests
	// to finish, on both the main listener(s) and the admin listener, after
	// a shutdown signal (SIGTERM/SIGINT) is received, as a Go duration
	// string (e.g. "30s"). A request still running when the grace period
	// elapses has its listener force-closed out from under it rather than
	// being waited on indefinitely.
	//
	// Default is "30s", unchanged from the hardcoded value sockguard used
	// before this field existed. Unlike HijackInactivityTimeout, 0 is a
	// valid value — it means "don't wait, close immediately" — so the field
	// is validated as a non-negative duration rather than a strictly
	// positive one; only a negative value or a string that fails to parse
	// is rejected.
	ShutdownGrace string `mapstructure:"shutdown_grace"`
}

// UpstreamConfig configures the upstream Docker daemon(s) sockguard proxies to.
//
// The legacy single-daemon shorthand is upstream.socket (a local unix socket).
// upstream.endpoints adds an ordered list of remote (TCP+TLS) or local daemons
// for the SAME logical daemon/swarm, health-checked with automatic failover to
// the first reachable endpoint. When endpoints is empty, socket is used. When
// endpoints is non-empty, it takes precedence and socket is ignored.
type UpstreamConfig struct {
	Socket string `mapstructure:"socket"`
	// RequestTimeout bounds the total lifetime of a single proxied upstream
	// request as a Go duration string (e.g. "30s"). ResponseHeaderTimeout only
	// caps the wait for response headers; a daemon that sends headers and then
	// hangs the body can still pin a request indefinitely. A non-disabled value
	// converts that hang into a fast 504 for ordinary finite requests.
	// Long-lived endpoints (/events, log/stats streams, image pull/build/push,
	// container export/get, container archive i.e. docker cp, and the blocking
	// /containers/{id}/wait) are exempt so the deadline never severs a
	// legitimately long response.
	//
	// Default is "60s" (changed from unlimited default prior to v1.5). Set
	// "off" to explicitly disable the deadline; the legacy empty string ("")
	// remains valid for backward compatibility with configs written before
	// "off" existed. Use RequestTimeoutDisabled to check either spelling — it
	// is the single source of truth validate.go and cmd/serve.go both consult.
	// Any other value must parse as a positive Go duration; 0 and negative
	// durations are validation errors.
	//
	// Caveat: SOCKGUARD_UPSTREAM_REQUEST_TIMEOUT="" (an explicitly empty env
	// var) is treated as UNSET by Viper and falls through to the "60s"
	// default rather than disabling it — only the literal "off" reliably
	// disables the deadline via environment variable. An explicit
	// request_timeout: "" in YAML does correctly disable it, since YAML
	// values bypass Viper's env-emptiness gate. Prefer "off" in both
	// channels.
	RequestTimeout string `mapstructure:"request_timeout"`
	// ResponseHeaderTimeout bounds how long sockguard waits for the daemon's
	// response headers on ordinary requests, as a Go duration string (e.g.
	// "30s"). Default is "30s", the value that was hard-coded before this field
	// existed. Set "off" to disable the deadline. Container stop/restart (Docker
	// and libpod), the prune endpoints, /system/df and the other long-lived
	// endpoints skip it, because the daemon sends no headers until that work
	// finishes. Any other value must parse as a positive Go duration; unlike
	// RequestTimeout there is no legacy empty-string spelling, so an empty value
	// is rejected. Reload-immutable: it is bound into the upstream transport at
	// startup.
	ResponseHeaderTimeout string `mapstructure:"response_header_timeout"`
	// HijackInactivityTimeout bounds how long a hijacked connection (docker
	// attach, exec start) may sit idle in either direction — no bytes read
	// or written — before sockguard tears it down, as a Go duration string
	// (e.g. "10m"). It refreshes on activity, so it never caps the total
	// session length of an active `docker exec`/`attach`, only how long a
	// forgotten one is left open. Unlike RequestTimeout, hijacked connections
	// are exempt from request_timeout entirely (see its doc comment) — this
	// is their only deadline.
	//
	// Default is "10m", unchanged from the hardcoded value hijack.go used
	// before this field existed. Unlike RequestTimeout there is no "off"
	// spelling: 0 and negative durations are validation errors, same as
	// RequestTimeout, but there is also no legacy empty-string disable path
	// to preserve, so an empty value is rejected too. Any other value must
	// parse as a positive Go duration.
	HijackInactivityTimeout string `mapstructure:"hijack_inactivity_timeout"`
	// Flavor names the container engine behind the upstream: "auto" (the
	// default), "docker", or "podman".
	//
	// It exists because Podman's Docker-compat GET /events does not evaluate
	// the `filters` parameter the way dockerd does. Podman serves /events and
	// /libpod/events from one handler and ORs several values under a single
	// filter key, so the label selectors a visibility policy injects to narrow
	// the stream widen it instead. Sockguard has to know which engine it is
	// talking to before it writes that filter; see internal/upstreamflavor.
	//
	// "auto" probes the daemon's GET /version once at startup, before the
	// listener binds. An explicit "docker" or "podman" is taken as given and
	// no probe runs — nothing on the network can move an operator's stated
	// answer. A probe that fails, times out, or reports an engine sockguard
	// does not recognize fails startup with a message naming this field,
	// because both possible guesses are wrong in opposite directions and
	// neither is safe to make silently.
	//
	// Reload-immutable, like upstream.socket and upstream.endpoints: it
	// describes the same daemon those name, and the resolved value is bound
	// into the handler chain at startup.
	Flavor string `mapstructure:"flavor"`
	// Endpoints is an ordered failover set. The first entry is the preferred
	// primary; later entries are tried when earlier ones fail their health
	// probe. Every endpoint MUST address the same logical daemon/swarm —
	// container IDs, exec sessions, and owner labels are daemon-local, so
	// failover only makes sense across redundant endpoints (a swarm VIP plus
	// its managers, an HA pair behind keepalived), not distinct daemons.
	Endpoints []UpstreamEndpoint `mapstructure:"endpoints"`
	// Failover tunes the active health-probe loop that drives endpoint
	// selection. Ignored unless endpoints is set.
	Failover UpstreamFailover `mapstructure:"failover"`
}

// RequestTimeoutDisabled reports whether the per-request upstream deadline is
// explicitly disabled: the canonical "off" sentinel or the legacy empty
// string, both of which mean "no deadline". Centralizing the check here
// means validate.go and cmd/serve.go read the same definition of "disabled"
// and cannot drift on it. Comparison is exact-case, matching the existing
// enum style elsewhere in config (log.level, response.deny_verbosity) — "OFF"
// or "Off" is not recognized and falls through to duration parsing, where it
// fails validation.
func (u UpstreamConfig) RequestTimeoutDisabled() bool {
	return u.RequestTimeout == "" || u.RequestTimeout == "off"
}

// ResponseHeaderTimeoutDisabled reports whether the response-header deadline
// is explicitly disabled with the "off" sentinel (exact case).
func (u UpstreamConfig) ResponseHeaderTimeoutDisabled() bool {
	return u.ResponseHeaderTimeout == "off"
}

// UpstreamEndpoint is one daemon in an ordered failover set.
type UpstreamEndpoint struct {
	// Address is a Docker-style upstream address: a unix socket
	// ("unix:///var/run/docker.sock" or a bare path) or a remote daemon
	// ("tcp://host:2376").
	Address string `mapstructure:"address"`
	// TLS configures the client certificate, key, and CA used to dial a remote
	// daemon over TLS. Required for tcp:// endpoints unless
	// insecure_allow_plain_tcp is set. Meaningless for unix sockets.
	TLS UpstreamTLSConfig `mapstructure:"tls"`
	// InsecureAllowPlainTCP permits a tcp:// endpoint with no TLS material,
	// exposing the Docker API in plaintext to anyone on the path. Mirrors the
	// listener-side insecure_allow_plain_tcp acknowledgement.
	InsecureAllowPlainTCP bool `mapstructure:"insecure_allow_plain_tcp"`
}

// UpstreamTLSConfig is the client-side TLS material for dialing a remote daemon.
type UpstreamTLSConfig struct {
	// CAFile verifies the remote daemon's server certificate. Empty uses the
	// system roots.
	CAFile string `mapstructure:"ca_file"`
	// CertFile and KeyFile present a client certificate to the daemon (mutual
	// TLS). Both set together or both empty.
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
	// ServerName overrides the SNI / verified hostname. Empty derives it from
	// the address host.
	ServerName string `mapstructure:"server_name"`
}

// UpstreamFailover tunes the endpoint health-probe loop.
type UpstreamFailover struct {
	// HealthInterval is the active probe period (Go duration, e.g. "5s"). Empty
	// uses the resolver default. A negative duration disables continuous
	// probing (a single startup probe still runs).
	HealthInterval string `mapstructure:"health_interval"`
	// HealthTimeout bounds each probe (Go duration, e.g. "2s"). Empty uses the
	// resolver default.
	HealthTimeout string `mapstructure:"health_timeout"`
}

// LogConfig configures logging.
type LogConfig struct {
	Level     string         `mapstructure:"level"`
	Format    string         `mapstructure:"format"`
	Output    string         `mapstructure:"output"`
	AccessLog bool           `mapstructure:"access_log"`
	Audit     AuditLogConfig `mapstructure:"audit"`
}

// AuditLogConfig configures the dedicated audit-event pipeline.
type AuditLogConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Format  string `mapstructure:"format"`
	Output  string `mapstructure:"output"`
}

// ResponseConfig configures HTTP responses returned by sockguard itself.
type ResponseConfig struct {
	DenyVerbosity         string   `mapstructure:"deny_verbosity"`
	RedactContainerEnv    bool     `mapstructure:"redact_container_env"`
	RedactMountPaths      bool     `mapstructure:"redact_mount_paths"`
	RedactNetworkTopology bool     `mapstructure:"redact_network_topology"`
	RedactSensitiveData   bool     `mapstructure:"redact_sensitive_data"`
	VisibleResourceLabels []string `mapstructure:"visible_resource_labels"`
	// NamePatterns is a list of glob patterns matched against container Names[0]
	// (leading "/" stripped) and image RepoTags short names. Resources whose
	// name does not match at least one pattern are hidden. Empty means no
	// name-based filtering.
	NamePatterns []string `mapstructure:"name_patterns"`
	// ImagePatterns is a list of glob patterns matched against container Image
	// field and image RepoTags full references. Resources whose image reference
	// does not match at least one pattern are hidden. Empty means no image-based
	// filtering.
	ImagePatterns []string `mapstructure:"image_patterns"`
	// VisibleNetworks is a list of exact, case-sensitive network names. A
	// container is visible only if it is attached to at least one of them, and
	// GET /networks and GET /networks/{id} show only the listed networks. Each
	// network's membership (Containers, and a verbose inspect's Services) is
	// narrowed to what the policy lets through under any visibility policy, not
	// only this axis. It is ANDed with the
	// other container axes. Empty means no network-based filtering.
	VisibleNetworks []string `mapstructure:"visible_networks"`
	// RedactHostTopology redacts GET /info fields that fingerprint the host's
	// container runtime plumbing: Containerd, FirewallBackend,
	// DiscoveredDevices, and NRI. Separate from RedactNetworkTopology (which
	// covers swarm/network addressing) — this is host-process/device topology.
	// Default false (opt-in). No shipped preset enables it.
	RedactHostTopology bool `mapstructure:"redact_host_topology"`
	// AllowAttestationStatements permits GET /images/{name}/attestations
	// responses that include the full in-toto statement content
	// (?statement=true). Engine API 1.55 added this endpoint; broad allow
	// rules such as "/images/**" (portainer.yaml) admit it at the rule-engine
	// layer without knowing it exists, so this response-layer gate closes
	// that gap independent of the rule set. Default false.
	AllowAttestationStatements bool `mapstructure:"allow_attestation_statements"`
	// MaxBufferedBody caps the upstream response bodies sockguard buffers to
	// filter or redact them: container, image and other list responses, inspect
	// bodies and GET /system/df. A body over the cap is refused with a 502 that
	// names this setting. A size string ("8MiB", "32MiB", "1GiB") or a byte
	// count; default 8MiB, maximum 256MiB. Large hosts with thousands of
	// containers or images need it raised.
	MaxBufferedBody string `mapstructure:"max_buffered_body"`
}

// DefaultMaxBufferedBody is the response.max_buffered_body default, in the
// spelling the config file would use.
const DefaultMaxBufferedBody = "8MiB"

// MaxBufferedBodyBytes returns response.max_buffered_body in bytes. An unset or
// unparseable value (validation rejects the latter) yields the default.
func (r ResponseConfig) MaxBufferedBodyBytes() int64 {
	if strings.TrimSpace(r.MaxBufferedBody) == "" {
		return filter.MaxResponseBodyBytes
	}
	n, err := bytesize.Parse(r.MaxBufferedBody)
	if err != nil {
		return filter.MaxResponseBodyBytes
	}
	return n
}

// RequestBodyConfig configures request-body inspection policies.
type RequestBodyConfig struct {
	// ContainerNames limits the names a container answers to on a shared
	// network, on every Docker and libpod route that can set one.
	ContainerNames        ContainerNamesRequestBodyConfig        `mapstructure:"container_names"`
	ContainerCreate       ContainerCreateRequestBodyConfig       `mapstructure:"container_create"`
	LibpodContainerCreate LibpodContainerCreateRequestBodyConfig `mapstructure:"libpod_container_create"`
	// Exec configures body inspection for BOTH the Docker-compat exec
	// create/start endpoints AND their libpod equivalents
	// (POST /libpod/containers/*/exec, POST /libpod/exec/*/start). There is
	// deliberately no separate libpod_exec block: libpod exec bodies are
	// decoded by the identical Go handler Docker-compat exec bodies are
	// (confirmed against Podman's own route table, see exec.go), so a split
	// config would just be a configure-one-forget-other trap (#148 design
	// doc, decision C3).
	Exec             ExecRequestBodyConfig             `mapstructure:"exec"`
	ImagePull        ImagePullRequestBodyConfig        `mapstructure:"image_pull"`
	ImagePush        ImagePushRequestBodyConfig        `mapstructure:"image_push"`
	Build            BuildRequestBodyConfig            `mapstructure:"build"`
	ContainerUpdate  ContainerUpdateRequestBodyConfig  `mapstructure:"container_update"`
	ContainerRemove  ContainerRemoveRequestBodyConfig  `mapstructure:"container_remove"`
	ContainerArchive ContainerArchiveRequestBodyConfig `mapstructure:"container_archive"`
	ImageLoad        ImageLoadRequestBodyConfig        `mapstructure:"image_load"`
	Volume           VolumeRequestBodyConfig           `mapstructure:"volume"`
	Network          NetworkRequestBodyConfig          `mapstructure:"network"`
	Secret           SecretRequestBodyConfig           `mapstructure:"secret"`
	Config           ConfigRequestBodyConfig           `mapstructure:"config"`
	Service          ServiceRequestBodyConfig          `mapstructure:"service"`
	Swarm            SwarmRequestBodyConfig            `mapstructure:"swarm"`
	Node             NodeRequestBodyConfig             `mapstructure:"node"`
	Plugin           PluginRequestBodyConfig           `mapstructure:"plugin"`
	// Buildkit configures the (currently deny-only — see issue #185 phase 1)
	// BuildKit gRPC mediation policy for POST /session and POST /grpc. An
	// absent block denies both endpoints internally even when an outer HTTP
	// rule allows them — there is no separate enabled toggle to drift out of
	// sync with the sub-blocks below. See BuildkitRequestBodyConfig's doc
	// comment for the full posture and validateBuildkitAckMutualExclusion in
	// validate.go for its interaction with InsecureAcceptOpaqueBuildkitTunnels.
	Buildkit BuildkitRequestBodyConfig `mapstructure:"buildkit"`
	// LibpodPodCreate configures body inspection for POST /libpod/pods/create
	// (Podman's native pod-create endpoint; pods have no Docker-compat
	// equivalent, so this is its own top-level key rather than reusing
	// container_create). #148.
	LibpodPodCreate LibpodPodCreateRequestBodyConfig `mapstructure:"libpod_pod_create"`
	// LibpodPlayKube configures the log driver allowlist for the logDriver and
	// logOptions query parameters of POST /libpod/play/kube (and its
	// /libpod/kube/play alias). The YAML body is not inspected, so this block
	// does not stand in for insecure_allow_body_blind_writes.
	LibpodPlayKube LibpodPlayKubeRequestBodyConfig `mapstructure:"libpod_play_kube"`
	// LibpodVolume, LibpodNetwork, and LibpodSecret configure body/query
	// inspection for the libpod-native volume/network/secret create
	// endpoints (POST /libpod/volumes/create, /libpod/networks/create,
	// /libpod/secrets/create). They reuse the EXISTING
	// Volume/Network/SecretRequestBodyConfig types — libpod's wire shapes
	// for these resources differ from Docker's (see libpod_volume.go,
	// libpod_network.go, libpod_secret.go for the decode structs and which
	// fields have no libpod analog), but the policy knobs an operator
	// reasons about are the same, so a second parallel type would only add
	// schema noise. #148.
	LibpodVolume  VolumeRequestBodyConfig  `mapstructure:"libpod_volume"`
	LibpodNetwork NetworkRequestBodyConfig `mapstructure:"libpod_network"`
	LibpodSecret  SecretRequestBodyConfig  `mapstructure:"libpod_secret"`
}

// ContainerNamesRequestBodyConfig limits the names a client's containers
// answer to on a shared network, so a client can't pose as another service.
type ContainerNamesRequestBodyConfig struct {
	// Allowed lists globs. When set, every name, hostname and network alias a
	// request sets on a container, pod or swarm service has to match one, and
	// routes whose names can't be read (libpod restore, quadlet install, play
	// kube, builds on a named network) are refused. A glob covers the whole
	// name, "*" stays inside one dot-separated label, and letter case is
	// ignored. A request that sets no name still passes. Empty changes nothing.
	Allowed []string `mapstructure:"allowed"`
}

// ContainerRemoveRequestBodyConfig configures query inspection for
// DELETE /containers/{id} and Podman's DELETE /libpod/containers/{id}. Docker
// treats any force, v, or link value other than an empty string, 0, no,
// false, or none as true, so each destructive behavior requires its own
// explicit opt-in. On the libpod route AllowRemoveVolumes also covers
// `volumes` and `depend`. Podman's DELETE /libpod/pods/{name} always deletes
// its containers' anonymous volumes, so it needs AllowRemoveVolumes on every
// request and AllowForce for `force`, and kube down (DELETE /libpod/play/kube
// and /libpod/kube/play) needs both on every request. All controls default
// to false.
type ContainerRemoveRequestBodyConfig struct {
	AllowForce         bool `mapstructure:"allow_force"`
	AllowRemoveVolumes bool `mapstructure:"allow_remove_volumes"`
	AllowRemoveLinks   bool `mapstructure:"allow_remove_links"`
}

// LibpodPlayKubeRequestBodyConfig configures query inspection for
// POST /libpod/play/kube.
type LibpodPlayKubeRequestBodyConfig struct {
	// AllowedLogDrivers allowlists the logDriver query parameter and
	// AllowedLogEndpointOptions lists the destination options logOptions may
	// carry, as a name or name=value. Same semantics as the container_create
	// fields. Default off.
	AllowedLogDrivers         []string `mapstructure:"allowed_log_drivers"`
	AllowedLogEndpointOptions []string `mapstructure:"allowed_log_endpoint_options"`
}

// LibpodPodCreateRequestBodyConfig configures body inspection for
// POST /libpod/pods/create. Cross-owner namespace-sharing checks and label
// injection for ownership are deferred to a follow-up PR (#148 design doc
// C6) — this config only covers the raw request-body gates below.
type LibpodPodCreateRequestBodyConfig struct {
	// AllowHostNetwork permits a pod-level NetNS of {"nsmode":"host"} — the
	// pod (and every container that joins it) shares the host network
	// namespace — or of {"nsmode":"path"}, which joins whatever network
	// namespace the path names. Mirrors container_create.allow_host_network's
	// posture for the pod-wide equivalent. Default false.
	AllowHostNetwork bool `mapstructure:"allow_host_network"`
	// AllowHostPID/IPC/UserNS/UTS each permit the pod's pidns, ipcns, userns
	// or utsns object's nsmode "host" and "path". They are the infra
	// container's namespaces, and a container that joins the pod can end up
	// in them. While one is false its namespace also refuses any nsmode
	// sockguard doesn't know. A pod spec has no cgroupns, so there is no
	// allow_host_cgroupns here. Default false.
	AllowHostPID    bool `mapstructure:"allow_host_pid"`
	AllowHostIPC    bool `mapstructure:"allow_host_ipc"`
	AllowHostUserNS bool `mapstructure:"allow_host_userns"`
	AllowHostUTS    bool `mapstructure:"allow_host_uts"`
	// AllowSharedPIDNamespace permits "pid" in the pod's shared_namespaces
	// list, letting every container in the pod see (and signal) every other
	// container's processes — the pod-wide analog of container_create's
	// PidMode: host, scoped to the pod rather than the host. Default false.
	AllowSharedPIDNamespace bool `mapstructure:"allow_shared_pid_namespace"`
	// AllowedInfraImageRegistries allowlists the registry the pod's
	// infra_image reference resolves to, reusing the same host-allowlist
	// shape as image_pull.allowed_registries. An empty infra_image (Podman's
	// built-in default pause image) is always allowed regardless of this
	// list. Default empty: any explicit infra_image is denied.
	AllowedInfraImageRegistries []string `mapstructure:"allowed_infra_image_registries"`
}

// ContainerCreateRequestBodyConfig configures body inspection for
// POST /containers/create requests.
type ContainerCreateRequestBodyConfig struct {
	AllowedCommands    [][]string `mapstructure:"allowed_commands"`
	AllowedEntrypoints [][]string `mapstructure:"allowed_entrypoints"`
	AllowedEnvVars     []string   `mapstructure:"allowed_env_vars"`
	DeniedEnvVars      []string   `mapstructure:"denied_env_vars"`
	AllowedEnvValues   []string   `mapstructure:"allowed_env_values"`
	// AllowedImages is an opt-in exact reference allowlist; empty is unrestricted.
	// Entries require an explicit registry, repository, and tag or digest.
	AllowedImages            []string               `mapstructure:"allowed_images"`
	AllowPrivileged          bool                   `mapstructure:"allow_privileged"`
	AllowHostNetwork         bool                   `mapstructure:"allow_host_network"`
	AllowHostPID             bool                   `mapstructure:"allow_host_pid"`
	AllowHostIPC             bool                   `mapstructure:"allow_host_ipc"`
	AllowedBindMounts        []string               `mapstructure:"allowed_bind_mounts"`
	AllowMountSourceMutation bool                   `mapstructure:"allow_mount_source_mutation"`
	AllowAllDevices          bool                   `mapstructure:"allow_all_devices"`
	AllowedDevices           []string               `mapstructure:"allowed_devices"`
	AllowDeviceRequests      bool                   `mapstructure:"allow_device_requests"`
	AllowedDeviceRequests    []AllowedDeviceRequest `mapstructure:"allowed_device_requests"`
	AllowDeviceCgroupRules   bool                   `mapstructure:"allow_device_cgroup_rules"`
	AllowedDeviceCgroupRules []string               `mapstructure:"allowed_device_cgroup_rules"`
	// AllowedGroupAdd lists canonical numeric gids HostConfig.GroupAdd may
	// carry; AllowedExtraHosts lists host:address entries HostConfig.ExtraHosts
	// may carry. Default empty: each field is denied outright.
	AllowedGroupAdd   []string `mapstructure:"allowed_group_add"`
	AllowedExtraHosts []string `mapstructure:"allowed_extra_hosts"`

	// DenyNegativeOomScoreAdj denies HostConfig.OomScoreAdj below zero, which
	// makes the kernel's OOM killer less likely to pick the container. Default
	// false.
	DenyNegativeOomScoreAdj bool `mapstructure:"deny_negative_oom_score_adj"`
	// AllowStorageOpts permits a non-empty HostConfig.StorageOpt (per-container
	// storage driver options, such as a rootfs size quota). Unlike the native
	// libpod_container_create.allow_storage_opts, which defaults to false, this
	// defaults to true so today's Docker-compat traffic keeps working; set it
	// to false to deny. A nil value (a client profile that never set it) is
	// treated as true.
	AllowStorageOpts *bool `mapstructure:"allow_storage_opts"`
	// AllowedVolumeDrivers limits HostConfig.VolumeDriver and every
	// Mounts[].VolumeOptions.DriverConfig.Name (and a service's mount driver)
	// to the listed volume driver names. An empty name, the daemon's default
	// driver, always passes. Default empty: no check.
	AllowedVolumeDrivers []string `mapstructure:"allowed_volume_drivers"`

	// UnknownFields chooses what happens to a create body key that no create
	// struct field or inert-list entry classifies: allow (default, forward it
	// unread), or warn (forward it and log one line per request naming the
	// unknown keys), or deny (refuse a create whose unknown key has a
	// non-zero value).
	UnknownFields string `mapstructure:"unknown_fields"`
	// AllowedUnknownFields lists dotted paths, in the form the unknown_fields
	// walk reports (HostConfig.NewField, HostConfig.Mounts[].BindOptions.Foo,
	// NetworkingConfig.EndpointsConfig.*.Foo), that count as known: no warn
	// line and no deny. Matching ignores letter case. Default empty.
	AllowedUnknownFields []string `mapstructure:"allowed_unknown_fields"`

	// MaxMemoryBytes caps memory in bytes. Zero disables this ceiling.
	MaxMemoryBytes int64 `mapstructure:"max_memory_bytes"`
	// MaxMemorySwapBytes caps combined memory and swap in bytes. Zero disables this ceiling.
	MaxMemorySwapBytes int64 `mapstructure:"max_memory_swap_bytes"`
	// MaxPids caps the process count. Zero disables this ceiling.
	MaxPids int64 `mapstructure:"max_pids"`
	// MaxNanoCPUs caps CPU time in billionths of a CPU. Zero disables this ceiling.
	MaxNanoCPUs int64 `mapstructure:"max_nano_cpus"`
	// MaxLogBufferBytes caps the non-blocking log buffer in bytes. Zero disables this ceiling.
	MaxLogBufferBytes int64 `mapstructure:"max_log_buffer_bytes"`

	RequireNoNewPrivileges     bool     `mapstructure:"require_no_new_privileges"`
	RequireNonRootUser         bool     `mapstructure:"require_non_root_user"`
	RequireNumericUser         bool     `mapstructure:"require_numeric_user"`
	RequireReadonlyRootfs      bool     `mapstructure:"require_readonly_rootfs"`
	RequireDropAllCapabilities bool     `mapstructure:"require_drop_all_capabilities"`
	AllowAllCapabilities       bool     `mapstructure:"allow_all_capabilities"`
	AllowedCapabilities        []string `mapstructure:"allowed_capabilities"`
	RequireMemoryLimit         bool     `mapstructure:"require_memory_limit"`
	RequireMemorySwapLimit     bool     `mapstructure:"require_memory_swap_limit"`
	RequireCPULimit            bool     `mapstructure:"require_cpu_limit"`
	// RequireCPULimitHard, unlike RequireCPULimit, only accepts a genuine
	// CPU-time cap: HostConfig.NanoCpus or CpuQuota. CpuShares (and CpuPeriod
	// set without CpuQuota) only set relative priority under contention — an
	// uncontended host still lets the container consume every CPU it can
	// schedule onto — so neither satisfies this stricter check. Independent
	// of RequireCPULimit: enabling this alone is sufficient; you do not also
	// need RequireCPULimit: true. Default false (opt-in).
	RequireCPULimitHard     bool     `mapstructure:"require_cpu_limit_hard"`
	RequirePidsLimit        bool     `mapstructure:"require_pids_limit"`
	AllowedSeccompProfiles  []string `mapstructure:"allowed_seccomp_profiles"`
	DenyUnconfinedSeccomp   bool     `mapstructure:"deny_unconfined_seccomp"`
	AllowedAppArmorProfiles []string `mapstructure:"allowed_apparmor_profiles"`
	DenyUnconfinedAppArmor  bool     `mapstructure:"deny_unconfined_apparmor"`
	AllowHostUserNS         bool     `mapstructure:"allow_host_userns"`
	AllowHostCgroupNS       bool     `mapstructure:"allow_host_cgroupns"`
	// AllowHostCgroupNSOnCgroupV1 allows HostConfig.CgroupnsMode=host (not
	// ns:<path>) only when the upstream daemon reports CgroupVersion "1" in
	// GET /info, probed at startup and refreshed from every endpoint. On cgroup
	// v1 "host" is the daemon default that docker inspect reports and recreate
	// tools replay. A daemon defaulting to private stays closed, as do unknown
	// or mixed versions. Default false.
	AllowHostCgroupNSOnCgroupV1 bool `mapstructure:"allow_host_cgroupns_on_cgroup_v1"`
	// RestrictNamespaceSharing gates HostConfig.NetworkMode/PidMode/IpcMode/
	// UTSMode/UsernsMode/CgroupnsMode values of the form "container:<ref>"
	// (join another container's namespace) against
	// AllowedNamespaceSharingContainers. Default false: container:<ref>
	// values continue to pass through unchecked exactly as before this knob
	// existed — AllowHostNetwork/PID/IPC/UserNS/CgroupNS above gate "host"
	// and "ns:<path>"; this is an independent, orthogonal gate. While true
	// it also refuses "ns:<path>" on the same fields, since a path can name
	// another container's namespace.
	RestrictNamespaceSharing bool `mapstructure:"restrict_namespace_sharing"`
	// AllowedNamespaceSharingContainers allowlists the container:<ref>
	// targets permitted when RestrictNamespaceSharing is true. Only
	// consulted when RestrictNamespaceSharing is true; empty denies every
	// container: ref.
	AllowedNamespaceSharingContainers []string `mapstructure:"allowed_namespace_sharing_containers"`
	// DenyNamespacePathMode denies HostConfig.NetworkMode values with an
	// "ns:" prefix (case-insensitive) even when AllowHostNetwork is true.
	// With AllowHostNetwork false they are refused already, as "ns:<path>"
	// is on every namespace mode whose host gate is off. Default false.
	DenyNamespacePathMode     bool             `mapstructure:"deny_namespace_path_mode"`
	AllowSysctls              bool             `mapstructure:"allow_sysctls"`
	RequiredLabels            []string         `mapstructure:"required_labels"`
	AllowedRuntimes           []string         `mapstructure:"allowed_runtimes"`
	ImageTrust                ImageTrustConfig `mapstructure:"image_trust"`
	DenySelinuxDisable        bool             `mapstructure:"deny_selinux_disable"`
	DenySelinuxLabelOverride  bool             `mapstructure:"deny_selinux_label_override"`
	DenyUnconfinedSystemPaths bool             `mapstructure:"deny_unconfined_system_paths"`
	// AllowTmpfsPrivilegedOptions permits exec/dev/suid re-enablement in
	// HostConfig.Mounts[].TmpfsOptions.Options and legacy HostConfig.Tmpfs.
	// Legacy comma-separated flags use Docker's last-wins ordering for each
	// enabling/restrictive pair. Default false.
	AllowTmpfsPrivilegedOptions bool `mapstructure:"allow_tmpfs_privileged_options"`
	// AllowLogPath permits a HostConfig.LogConfig.Config key a Podman
	// upstream reads as the container's log path: "path" in any letter case,
	// alone or ahead of an "=". Podman writes the container's output to that
	// path on the daemon host. dockerd has no such option. Default false.
	AllowLogPath bool `mapstructure:"allow_log_path"`
	// AllowRuntimeAnnotations permits org.criu.config and any
	// HostConfig.Annotations key that starts with run.oci. or
	// org.systemd.property., which switch OCI runtime behavior on, and the three
	// io.podman.annotations. keys Podman acts on (cid-file, autoremove,
	// autoremove-image). Podman maps HostConfig.Annotations into the
	// container's annotations, and removes the cid-file path when the
	// container is removed. Applies to a Podman upstream and to one that
	// is not known to be Docker. Other annotation keys pass. Default false.
	AllowRuntimeAnnotations bool `mapstructure:"allow_runtime_annotations"`

	// AllowedLogDrivers is an opt-in allowlist for HostConfig.LogConfig.Type (and a "driver" entry in LogConfig.Config). Empty, the default,
	// enforces nothing. An empty driver selects the daemon default and is always
	// allowed. While it is set, the log destination options (syslog-address,
	// gelf-address, fluentd-address, loki-url, splunk-url, awslogs-endpoint,
	// awslogs-credentials-endpoint) are refused unless AllowedLogEndpointOptions
	// lists them: a bare name allows any value, name=value only that exact
	// value. allow_log_path stays a separate gate.
	AllowedLogDrivers         []string `mapstructure:"allowed_log_drivers"`
	AllowedLogEndpointOptions []string `mapstructure:"allowed_log_endpoint_options"`

	// AllowedBindPropagation is an opt-in allowlist of the mount propagation
	// modes (private, rprivate, shared, rshared, slave, rslave) a bind in
	// HostConfig.Binds or HostConfig.Mounts may end up with. Empty, the
	// default, checks nothing. A bind that names no propagation is held to the
	// mode dockerd picks: rprivate, or rslave when its source is within the
	// daemon root (DockerRootDir from GET /info, read only when the verdict
	// depends on it; a failed read refuses the create).
	AllowedBindPropagation []string `mapstructure:"allowed_bind_propagation"`

	// DenyPublishedPorts refuses a create that publishes a port: HostConfig.PortBindings with at least one binding, or HostConfig.PublishAllPorts.
	// Default false.
	DenyPublishedPorts bool `mapstructure:"deny_published_ports"`
	// AllowedPortHostIPs, when set, requires every published port's host IP to
	// be listed. An empty host IP binds every interface and counts as 0.0.0.0, so it passes only when 0.0.0.0 is listed. IPv4-mapped IPv6 addresses compare equal to their IPv4 form.
	// Default empty: any host IP.
	AllowedPortHostIPs []string `mapstructure:"allowed_port_host_ips"`
	// AllowedNetworks, when set, requires every network the container joins to
	// resolve, through the daemon, to a listed network name. A network named
	// by ID or ID prefix is checked by the name it resolves to. "none" always
	// passes, "host" stays under allow_host_network, and a mode that joins an
	// existing namespace (container:<id>, ns:<path>, slirp4netns, pasta) is
	// refused. POST /networks/{id}/connect is held to this list too. Default empty: any network.
	AllowedNetworks []string `mapstructure:"allowed_networks"`
	// RequireInternalNetworks requires every network the container joins to
	// resolve, through the daemon, to a network created with internal: true
	// (no external egress). "none" passes. "host", "bridge", "default", an
	// empty NetworkMode (even with EndpointsConfig entries) and a mode that
	// joins an existing namespace (container:<id>, ns:<path>, slirp4netns,
	// pasta) are refused. POST /networks/{id}/connect is held to it too, and
	// request_body.network.require_internal_networks turns on the same two
	// checks. POST /build must pass networkmode=none or name an internal
	// network, and a BuildKit solve must run with no network (the
	// network.host entitlement is refused). POST /libpod/containers/create is
	// held to it through its netns and Networks fields (cni_networks and the
	// Networks key default are refused). The
	// routes it doesn't cover (libpod connect, pod create, play kube, restore,
	// quadlet install and build, and service create and update) are refused
	// while it is set.
	// Default false.
	RequireInternalNetworks bool `mapstructure:"require_internal_networks"`
}

// LibpodContainerCreateRequestBodyConfig configures body inspection for
// POST /libpod/containers/create requests — Podman's native SpecGenerator
// create endpoint, distinct from the Docker-compat container_create block
// above. Field names mirror ContainerCreateRequestBodyConfig where the
// underlying semantics map onto a libpod equivalent (see design doc #148),
// so operator knowledge transfers between the two surfaces; two fields
// (AllowSystemdMode, AllowCustomIDMappings) have no Docker analog, and
// AllowHostUTS has no compat option to mirror, because the compat create
// refuses a host UTS namespace unconditionally.
type LibpodContainerCreateRequestBodyConfig struct {
	// UnknownFields chooses what happens to a body key outside the pinned
	// SpecGenerator field set: allow (default, forward it unread), warn
	// (forward it and log one line per request naming the unknown keys), or
	// deny (refuse a create whose unknown key has a non-zero value).
	UnknownFields string `mapstructure:"unknown_fields"`
	// AllowedUnknownFields lists dotted paths, in the form the unknown_fields
	// walk reports (mystery, mounts[].name, healthconfig.name), that count as
	// known: no warn line and no deny. Matching ignores letter case. Default
	// empty.
	AllowedUnknownFields []string `mapstructure:"allowed_unknown_fields"`

	AllowedCommands    [][]string `mapstructure:"allowed_commands"`
	AllowedEntrypoints [][]string `mapstructure:"allowed_entrypoints"`
	AllowedEnvVars     []string   `mapstructure:"allowed_env_vars"`
	DeniedEnvVars      []string   `mapstructure:"denied_env_vars"`
	AllowedEnvValues   []string   `mapstructure:"allowed_env_values"`
	// AllowedImages is an opt-in exact reference allowlist; empty is unrestricted.
	// Entries require an explicit registry, repository, and tag or digest.
	AllowedImages   []string `mapstructure:"allowed_images"`
	AllowPrivileged bool     `mapstructure:"allow_privileged"`
	// AllowHostNetwork/PID/IPC/UserNS/UTS/CgroupNS each permit that
	// namespace object's nsmode "host" and "path". A path can name the
	// host's namespace, so it needs the same gate. While one is false its
	// namespace also refuses any nsmode sockguard doesn't know.
	AllowHostNetwork         bool     `mapstructure:"allow_host_network"`
	AllowHostPID             bool     `mapstructure:"allow_host_pid"`
	AllowHostIPC             bool     `mapstructure:"allow_host_ipc"`
	AllowHostUserNS          bool     `mapstructure:"allow_host_userns"`
	AllowHostUTS             bool     `mapstructure:"allow_host_uts"`
	AllowHostCgroupNS        bool     `mapstructure:"allow_host_cgroupns"`
	AllowedBindMounts        []string `mapstructure:"allowed_bind_mounts"`
	AllowMountSourceMutation bool     `mapstructure:"allow_mount_source_mutation"`
	AllowAllDevices          bool     `mapstructure:"allow_all_devices"`
	AllowedDevices           []string `mapstructure:"allowed_devices"`
	// AllowedGroupAdd and AllowedExtraHosts gate groups and hostadd with the
	// same grammar as the container_create fields. Default empty: denied.
	AllowedGroupAdd   []string `mapstructure:"allowed_group_add"`
	AllowedExtraHosts []string `mapstructure:"allowed_extra_hosts"`
	// AllowedSecrets, when set, requires the source of every secrets[] entry
	// and every secret_env value to match one of these names. An entry may use
	// "*" as a glob. Empty (the default) puts no limit on them. Libpod only:
	// the Docker-compatible create has no secret field.
	AllowedSecrets []string `mapstructure:"allowed_secrets"`

	// RestrictNamespaceSharing/AllowedNamespaceSharingContainers gate
	// netns/pidns/ipcns/userns/utsns/cgroupns objects of the form
	// {"nsmode":"container","value":"<ref>"}, mirroring
	// ContainerCreateRequestBodyConfig.RestrictNamespaceSharing.
	RestrictNamespaceSharing          bool     `mapstructure:"restrict_namespace_sharing"`
	AllowedNamespaceSharingContainers []string `mapstructure:"allowed_namespace_sharing_containers"`
	// DenyNamespacePathMode denies a netns of {"nsmode":"path"} even when
	// allow_host_network is true, like container_create.deny_namespace_path_mode
	// does for NetworkMode "ns:<path>". Default false.
	DenyNamespacePathMode bool `mapstructure:"deny_namespace_path_mode"`

	AllowAllCapabilities   bool     `mapstructure:"allow_all_capabilities"`
	AllowedCapabilities    []string `mapstructure:"allowed_capabilities"`
	AllowedSeccompProfiles []string `mapstructure:"allowed_seccomp_profiles"`
	DenyUnconfinedSeccomp  bool     `mapstructure:"deny_unconfined_seccomp"`

	AllowedAppArmorProfiles []string `mapstructure:"allowed_apparmor_profiles"`
	DenyUnconfinedAppArmor  bool     `mapstructure:"deny_unconfined_apparmor"`

	DenySelinuxDisable bool `mapstructure:"deny_selinux_disable"`
	// DenySelinuxLabelOverride denies selinux_opts entries other than
	// "disable" (type:, level:, user:, role:). Same name and meaning as
	// container_create.deny_selinux_label_override. Default false.
	DenySelinuxLabelOverride bool `mapstructure:"deny_selinux_label_override"`

	// RequireNoNewPrivileges requires no_new_privileges: true, and
	// RequireDropAllCapabilities requires cap_drop to include "ALL". Same
	// names and meanings as the container_create keys. Default false.
	RequireNoNewPrivileges     bool `mapstructure:"require_no_new_privileges"`
	RequireDropAllCapabilities bool `mapstructure:"require_drop_all_capabilities"`
	// RequiredLabels lists label keys the "labels" map must carry with a
	// non-blank value, like container_create.required_labels. Default empty.
	RequiredLabels []string `mapstructure:"required_labels"`

	RequireNonRootUser     bool `mapstructure:"require_non_root_user"`
	RequireNumericUser     bool `mapstructure:"require_numeric_user"`
	RequireReadonlyRootfs  bool `mapstructure:"require_readonly_rootfs"`
	RequireMemoryLimit     bool `mapstructure:"require_memory_limit"`
	RequireMemorySwapLimit bool `mapstructure:"require_memory_swap_limit"`
	RequireCPULimit        bool `mapstructure:"require_cpu_limit"`
	RequireCPULimitHard    bool `mapstructure:"require_cpu_limit_hard"`
	RequirePidsLimit       bool `mapstructure:"require_pids_limit"`

	// MaxMemoryBytes caps memory in bytes. Zero disables this ceiling.
	MaxMemoryBytes int64 `mapstructure:"max_memory_bytes"`
	// MaxMemorySwapBytes caps combined memory and swap in bytes. Zero disables this ceiling.
	MaxMemorySwapBytes int64 `mapstructure:"max_memory_swap_bytes"`
	// MaxPids caps the process count. Zero disables this ceiling.
	MaxPids int64 `mapstructure:"max_pids"`
	// MaxNanoCPUs caps CPU time in billionths of a CPU. Zero disables this ceiling.
	MaxNanoCPUs int64 `mapstructure:"max_nano_cpus"`
	// MaxLogBufferBytes caps the non-blocking log buffer in bytes. Zero disables this ceiling.
	MaxLogBufferBytes int64 `mapstructure:"max_log_buffer_bytes"`

	AllowSysctls bool `mapstructure:"allow_sysctls"`

	ImageTrust ImageTrustConfig `mapstructure:"image_trust"`

	// AllowSystemdMode permits a "systemd" value other than "false"
	// (SpecGenerator's own default, sent even when --systemd was never
	// passed). No Docker Engine API analog. Default false: fail-closed.
	AllowSystemdMode bool `mapstructure:"allow_systemd_mode"`

	// AllowCustomIDMappings permits a non-default idmappings.UIDMap/GIDMap
	// or --userns=auto. A blunt gate for v1.6; default false.
	AllowCustomIDMappings bool `mapstructure:"allow_custom_id_mappings"`

	// AllowLogPath permits the two log destinations a create can put on the
	// daemon host: log_configuration.path, the file the container's output
	// is written to, and a healthLogDestination other than "local" or
	// "events_logger", the directory healthcheck results are written into.
	// Same name as container_create.allow_log_path, and neither opens the
	// other's route. Default false.
	AllowLogPath bool `mapstructure:"allow_log_path"`

	// AllowedLogDrivers is an opt-in allowlist for log_configuration.driver and .options. Empty, the default,
	// enforces nothing. An empty driver selects the daemon default and is always
	// allowed. While it is set, the log destination options (syslog-address,
	// gelf-address, fluentd-address, loki-url, splunk-url, awslogs-endpoint,
	// awslogs-credentials-endpoint) are refused unless AllowedLogEndpointOptions
	// lists them: a bare name allows any value, name=value only that exact
	// value. allow_log_path stays a separate gate.
	AllowedLogDrivers         []string `mapstructure:"allowed_log_drivers"`
	AllowedLogEndpointOptions []string `mapstructure:"allowed_log_endpoint_options"`

	// AllowedBindPropagation is container_create's allowlist, held against the
	// propagation options of mounts[] and volumes[] entries and against
	// rootfs_propagation. A bind that names none gets Podman's default,
	// rprivate. Default empty: off.
	AllowedBindPropagation []string `mapstructure:"allowed_bind_propagation"`

	// DenyPublishedPorts refuses a create that publishes a port: portmappings, or publish_image_ports: true.
	// Default false.
	DenyPublishedPorts bool `mapstructure:"deny_published_ports"`
	// AllowedPortHostIPs, when set, requires every published port's host IP to
	// be listed. An empty host IP binds every interface and counts as 0.0.0.0, so it passes only when 0.0.0.0 is listed. IPv4-mapped IPv6 addresses compare equal to their IPv4 form.
	// Default empty: any host IP.
	AllowedPortHostIPs []string `mapstructure:"allowed_port_host_ips"`
	// AllowedNetworks, when set, requires every network the container joins to
	// resolve, through the daemon, to a listed network name. A network named
	// by ID or ID prefix is checked by the name it resolves to. "none" always
	// passes, "host" stays under allow_host_network, and a mode that joins an
	// existing namespace (container:<id>, ns:<path>, slirp4netns, pasta) is
	// refused. POST /libpod/networks/{name}/connect is held to this list too. Default empty: any network.
	AllowedNetworks []string `mapstructure:"allowed_networks"`

	// AllowTmpfsPrivilegedOptions permits a mounts[] entry of type tmpfs
	// whose options re-enable exec, dev or suid (last option wins). Same
	// name as container_create.allow_tmpfs_privileged_options, and neither
	// opens the other's route. Default false.
	AllowTmpfsPrivilegedOptions bool `mapstructure:"allow_tmpfs_privileged_options"`

	// AllowedRuntimes, AllowDeviceCgroupRules, AllowedDeviceCgroupRules,
	// AllowDeviceRequests and DenyUnconfinedSystemPaths are the libpod
	// spellings of the same-named container_create fields, gating
	// oci_runtime, device_cgroup_rule, gpus and unmask. The last one also
	// covers proc and sysfs mounts entries. Defaults match the
	// Docker side: runtimes, cgroup rules and gpus denied, unmask allowed.
	AllowedRuntimes           []string `mapstructure:"allowed_runtimes"`
	AllowDeviceCgroupRules    bool     `mapstructure:"allow_device_cgroup_rules"`
	AllowedDeviceCgroupRules  []string `mapstructure:"allowed_device_cgroup_rules"`
	AllowDeviceRequests       bool     `mapstructure:"allow_device_requests"`
	DenyUnconfinedSystemPaths bool     `mapstructure:"deny_unconfined_system_paths"`

	// AllowedGPUs lists the exact gpus entries a libpod create may carry, and
	// AllowedCDIDevices the exact fully qualified CDI names (vendor/class=name)
	// it may carry in devices. Both are byte-for-byte matches, default empty
	// (deny), and are skipped by allow_device_requests and allow_all_devices.
	AllowedGPUs       []string `mapstructure:"allowed_gpus"`
	AllowedCDIDevices []string `mapstructure:"allowed_cdi_devices"`

	// AllowUnifiedCgroupSettings permits a non-empty "unified" map, raw
	// cgroup v2 knobs Podman writes straight into the container's cgroup.
	// No Docker Engine API analog. Default false.
	AllowUnifiedCgroupSettings bool `mapstructure:"allow_unified_cgroup_settings"`

	// AllowEnvHost permits "env_host": true, which copies the Podman
	// daemon's environment into the container. No Docker Engine API analog.
	// Default false.
	AllowEnvHost bool `mapstructure:"allow_env_host"`

	// AllowStorageOpts permits a non-empty "storage_opts" map, the
	// container's own storage options (a rootfs size quota, for one).
	// Default false.
	AllowStorageOpts bool `mapstructure:"allow_storage_opts"`

	// DenyNegativeOomScoreAdj denies a negative "oom_score_adj", mirroring
	// container_create.deny_negative_oom_score_adj. Default false.
	DenyNegativeOomScoreAdj bool `mapstructure:"deny_negative_oom_score_adj"`

	// AllowRuntimeAnnotations permits org.criu.config and any "annotations"
	// key that starts with run.oci. or org.systemd.property., which switch
	// OCI runtime behavior on. Other annotation keys, including the
	// io.podman.annotations. markers podman-remote sends, are not gated.
	// Default false.
	AllowRuntimeAnnotations bool `mapstructure:"allow_runtime_annotations"`
}

// ImageTrustConfig configures cosign signature verification for images
// referenced in POST /containers/create.
type ImageTrustConfig struct {
	// Mode controls enforcement: off | warn | enforce. Default: off.
	Mode string `mapstructure:"mode"`
	// AllowedSigningKeys lists PEM-encoded public keys that are trusted to
	// sign images. Keyed verification is attempted before keyless.
	AllowedSigningKeys []SigningKeyConfig `mapstructure:"allowed_signing_keys"`
	// AllowedKeyless lists Fulcio-issued OIDC identity patterns. Each entry
	// must specify an exact issuer URL and a regex against the cert's SAN.
	AllowedKeyless []KeylessConfig `mapstructure:"allowed_keyless"`
	// RequireRekorInclusion requires a Rekor tlog inclusion proof for keyless
	// verification. Default true.
	RequireRekorInclusion bool `mapstructure:"require_rekor_inclusion"`
	// VerifyTimeout overrides the default 10s end-to-end image-trust deadline.
	VerifyTimeout string `mapstructure:"verify_timeout"`
	// AllowAllRegistries permits signature discovery against any registry the
	// client names. Default false.
	AllowAllRegistries bool `mapstructure:"allow_all_registries"`
	// AllowOfficial permits Docker Hub official images (docker.io/library/*).
	AllowOfficial bool `mapstructure:"allow_official"`
	// AllowedRegistries lists registry hosts signature discovery may contact.
	AllowedRegistries []string `mapstructure:"allowed_registries"`
}

// SigningKeyConfig is one entry in image_trust.allowed_signing_keys.
type SigningKeyConfig struct {
	// PEM is the PEM-encoded public key (ECDSA, RSA, or ed25519).
	PEM string `mapstructure:"pem"`
}

// KeylessConfig is one entry in image_trust.allowed_keyless.
type KeylessConfig struct {
	// Issuer is the exact OIDC issuer URL to match against the Fulcio cert.
	Issuer string `mapstructure:"issuer"`
	// SubjectPattern is a Go regexp matched against the cert's SAN.
	SubjectPattern string `mapstructure:"subject_pattern"`
}

// AllowedDeviceRequest is a single entry in the allowed_device_requests allowlist.
// Driver is required and must exactly match the request's Driver field (after
// lowercasing), except that AllowEmptyDriver also admits an empty one.
// AllowedCapabilities is a list of capability-sets; the request's capability
// sets must each be a subset of at least one allowlisted set.
// MaxCount, when non-nil, bounds the request Count; -1 means "all" and is only
// permitted when MaxCount is also -1.
type AllowedDeviceRequest struct {
	Driver              string     `mapstructure:"driver"`
	AllowedCapabilities [][]string `mapstructure:"allowed_capabilities"`
	MaxCount            *int       `mapstructure:"max_count"`
	// DeviceIDs, when set, pins the request to these exact device IDs (for
	// example CDI names like nvidia.com/gpu=0). Matching is byte for byte; a
	// request with no IDs or a non-zero Count is denied against this entry.
	DeviceIDs []string `mapstructure:"device_ids"`
	// Count, when set, requires the request Count to equal it exactly.
	Count *int `mapstructure:"count"`
	// Options, when non-empty, lists the only DeviceRequest Options entries
	// the request may carry. Keys and values match byte for byte; any other
	// entry is denied. A request with no Options still matches.
	Options map[string]string `mapstructure:"options"`
	// AllowEmptyDriver also matches a request whose Driver is empty, which
	// docker run --gpus all sends. Every other limit on the entry still
	// applies, a request that names device IDs needs DeviceIDs on the entry,
	// and an empty capability set is denied. The daemon picks the driver by
	// capability, so on a host with only AMD's GPU tooling an entry that says
	// nvidia grants the AMD GPUs. Podman's Docker-compatible API only acts on
	// cdi requests, so leave this off for Podman. Requires
	// allowed_capabilities and can't be set with driver cdi. Default false.
	AllowEmptyDriver bool `mapstructure:"allow_empty_driver"`
}

// ExecRequestBodyConfig configures body inspection for exec creation/start.
type ExecRequestBodyConfig struct {
	AllowPrivileged bool       `mapstructure:"allow_privileged"`
	AllowRootUser   bool       `mapstructure:"allow_root_user"`
	AllowedCommands [][]string `mapstructure:"allowed_commands"`
	// AllowedUsers, when non-empty, pins the exec User to these exact values
	// (whitespace-trimmed, case-sensitive, no group stripping). The empty
	// string is a valid entry meaning "User unset". It applies on top of
	// allow_root_user, which still decides whether a root or empty User
	// passes. Default empty means no pin.
	AllowedUsers []string `mapstructure:"allowed_users"`
	// RequireNumericUser accepts only a numeric uid[:gid] exec User where
	// allow_root_user: false or allowed_users would otherwise judge it by
	// name, and denies a name. The engine resolves a name through the target
	// image's passwd file, which Sockguard can't read, so a non-root-looking
	// name may still be UID 0. Default false keeps names accepted.
	RequireNumericUser bool `mapstructure:"require_numeric_user"`
	// AllowedEnvVars, when non-empty, restricts the exec-create Env array to
	// these variable names — matched by name only (the substring before the
	// first "="), exact string comparison, case-sensitive; the value is
	// never inspected. Default empty means no restriction at all: unlike
	// AllowedCommands (whose empty default denies every exec), an empty
	// AllowedEnvVars is a deliberate zero-behavior-change default so
	// enabling exec command allowlisting does not also silently start
	// denying every exec session's environment.
	AllowedEnvVars []string `mapstructure:"allowed_env_vars"`
	// DeniedEnvVars variable names are always blocked and are checked
	// before AllowedEnvVars, so a name present in both lists is denied
	// (fail closed on operator misconfiguration). Default empty means
	// nothing is blocked.
	DeniedEnvVars []string `mapstructure:"denied_env_vars"`
	// AllowedEnvValues optionally pins selected exec environment entries to
	// exact NAME=VALUE strings. A variable name represented here is denied
	// unless the complete entry exactly matches one of its configured values;
	// values are compared but never included in denial reasons or logs. Names
	// not represented here continue to follow AllowedEnvVars/DeniedEnvVars.
	AllowedEnvValues []string `mapstructure:"allowed_env_values"`
}

// ImagePullRequestBodyConfig configures inspection for POST /images/create.
type ImagePullRequestBodyConfig struct {
	AllowImports       bool     `mapstructure:"allow_imports"`
	AllowAllRegistries bool     `mapstructure:"allow_all_registries"`
	AllowOfficial      bool     `mapstructure:"allow_official"`
	AllowedRegistries  []string `mapstructure:"allowed_registries"`
	// AllowedPlatforms is the os/arch[/variant] list a pull may name, on
	// POST /images/create and POST /libpod/images/pull. Empty checks nothing.
	// It isn't read by build, service, plugin or container create policies.
	AllowedPlatforms []string `mapstructure:"allowed_platforms"`
}

// ImagePushRequestBodyConfig configures the registry allowlist for image,
// plugin and manifest pushes. It is active only when AllowedRegistries is
// non-empty; absent or empty leaves pushes as they were.
type ImagePushRequestBodyConfig struct {
	AllowedRegistries []string `mapstructure:"allowed_registries"`
	// RegistryAliases maps a host a client may name to the host the daemon
	// reaches for it. The target is what AllowedRegistries is checked against.
	// It is a list of pairs rather than a map: Viper splits map keys on "."
	// and registry hosts are full of dots, so a host-keyed map does not load.
	RegistryAliases []ImagePushRegistryAlias `mapstructure:"registry_aliases"`
}

// ImagePushRegistryAlias is one registry_aliases entry.
type ImagePushRegistryAlias struct {
	From string `mapstructure:"from"`
	To   string `mapstructure:"to"`
}

// BuildRequestBodyConfig configures inspection for POST /build.
type BuildRequestBodyConfig struct {
	AllowedPodmanControls []string `mapstructure:"allowed_podman_controls"`
	AllowRemoteContext    bool     `mapstructure:"allow_remote_context"`
	AllowHostNetwork      bool     `mapstructure:"allow_host_network"`
	AllowRunInstructions  bool     `mapstructure:"allow_run_instructions"`
	// RestrictBaseImagesToImagePull holds every image the Dockerfile and the
	// request name (Dockerfile FROM, COPY --from, RUN --mount from=, and the
	// cachefrom query parameter) to the registry allowlist request_body.image_pull applies to a pull, on
	// POST /build and POST /libpod/build. It is off by default. When on, a
	// build whose Dockerfile can't be read from the request body (a remote
	// context, a BuildKit session or tunnel, a Dockerfile the context lacks),
	// a `# syntax=` frontend, a BUILDKIT_SYNTAX argument, and a base image
	// reference that can't be fully resolved are refused.
	RestrictBaseImagesToImagePull bool `mapstructure:"restrict_base_images_to_image_pull"`
}

// ContainerUpdateRequestBodyConfig configures inspection for
// POST /containers/*/update.
type ContainerUpdateRequestBodyConfig struct {
	AllowPrivileged      bool `mapstructure:"allow_privileged"`
	AllowAllDevices      bool `mapstructure:"allow_all_devices"`
	AllowCapabilities    bool `mapstructure:"allow_capabilities"`
	AllowResourceUpdates bool `mapstructure:"allow_resource_updates"`
	AllowRestartPolicy   bool `mapstructure:"allow_restart_policy"`

	// RequireMemoryLimit/RequireCPULimit/RequireCPULimitHard/RequirePidsLimit
	// revalidate the container's EFFECTIVE resource state (current values
	// merged with the request's explicit fields, using Docker's own update
	// merge semantics) against the same requirements container_create.require_*
	// enforces at create time. Names are copied verbatim from
	// ContainerCreateRequestBodyConfig so operator knowledge transfers. All
	// default false (opt-in, v1.x-safe).
	//
	// Evaluated ONLY when AllowResourceUpdates is true: when it is false, the
	// existing blanket deny of every resource-control field already preserves
	// the create-time guarantee, so there is nothing for these flags to add.
	// Enabling any of these while AllowResourceUpdates is false is accepted
	// (not a config error) but inert; sockguard logs a startup/reload warning
	// since it is very likely operator confusion.
	//
	// Ratchet behavior: because the check runs against the merged EFFECTIVE
	// state rather than only the fields the request touches, a container that
	// predates a newly-enabled requirement (e.g. one created with no memory
	// limit) will have its NEXT guarded update denied until a compliant value
	// is supplied — even an update that does not itself touch resources. See
	// the migration note in docs/content/docs/configuration.mdx.
	RequireMemoryLimit     bool `mapstructure:"require_memory_limit"`
	RequireMemorySwapLimit bool `mapstructure:"require_memory_swap_limit"`
	RequireCPULimit        bool `mapstructure:"require_cpu_limit"`
	RequireCPULimitHard    bool `mapstructure:"require_cpu_limit_hard"`
	RequirePidsLimit       bool `mapstructure:"require_pids_limit"`

	// MaxMemoryBytes caps memory in bytes. Zero disables this ceiling.
	// Applies to the effective state when allow_resource_updates is true.
	MaxMemoryBytes int64 `mapstructure:"max_memory_bytes"`
	// MaxMemorySwapBytes caps combined memory and swap in bytes. Zero disables this ceiling.
	// Applies to the effective state when allow_resource_updates is true.
	MaxMemorySwapBytes int64 `mapstructure:"max_memory_swap_bytes"`
	// MaxPids caps the process count. Zero disables this ceiling.
	// Applies to the effective state when allow_resource_updates is true.
	MaxPids int64 `mapstructure:"max_pids"`
	// MaxNanoCPUs caps CPU time in billionths of a CPU. Zero disables this ceiling.
	// Applies to the effective state when allow_resource_updates is true.
	MaxNanoCPUs int64 `mapstructure:"max_nano_cpus"`
}

// ContainerArchiveRequestBodyConfig configures inspection for
// PUT /containers/*/archive.
type ContainerArchiveRequestBodyConfig struct {
	AllowedPaths       []string `mapstructure:"allowed_paths"`
	AllowSetID         bool     `mapstructure:"allow_setid"`
	AllowDeviceNodes   bool     `mapstructure:"allow_device_nodes"`
	AllowEscapingLinks bool     `mapstructure:"allow_escaping_links"`
}

// ImageLoadRequestBodyConfig configures inspection for POST /images/load.
type ImageLoadRequestBodyConfig struct {
	AllowAllRegistries bool     `mapstructure:"allow_all_registries"`
	AllowOfficial      bool     `mapstructure:"allow_official"`
	AllowedRegistries  []string `mapstructure:"allowed_registries"`
	AllowUntagged      bool     `mapstructure:"allow_untagged"`
	// MaxBodyBytes caps the archive as sent. Zero uses the 512 MiB default.
	MaxBodyBytes int64 `mapstructure:"max_body_bytes"`
	// MaxDecompressedBytes caps a gzip archive after decompression, and the
	// logical size of an OCI archive's blobs. Zero uses the 2 GiB default.
	MaxDecompressedBytes int64 `mapstructure:"max_decompressed_bytes"`
}

// VolumeRequestBodyConfig configures inspection for POST /volumes/create and
// PUT /volumes/{name}.
type VolumeRequestBodyConfig struct {
	AllowCustomDrivers bool `mapstructure:"allow_custom_drivers"`
	AllowDriverOpts    bool `mapstructure:"allow_driver_opts"`
	// AllowClusterVolumeSecrets permits ClusterVolumeSpec.Secrets on
	// PUT /volumes/{name}, the Swarm cluster-volume (CSI) update. Default
	// false: each entry names a Swarm secret the daemon hands to the CSI
	// plugin, so rewriting the list points the plugin at a secret the caller
	// was never granted. allow_cluster_volume_updates does not admit
	// Secrets; this is the only flag that does.
	//
	// The two cluster-volume flags have no libpod analog — Podman has no
	// swarm mode, no CSI cluster volumes, and no PUT volume route at all —
	// so the libpod_volume block that otherwise reuses this type verbatim
	// never consults either of them.
	AllowClusterVolumeSecrets bool `mapstructure:"allow_cluster_volume_secrets"`
	// AllowClusterVolumeUpdates permits every other ClusterVolumeSpec field
	// on PUT /volumes/{name}: Availability, Group, AccessMode,
	// CapacityRange and AccessibilityRequirements. Default false, because
	// Availability drain or pause forces an in-use volume off every node
	// publishing it and the rest re-shape how and where it is published.
	// See filter/volume.go's volumeClusterSpec.
	AllowClusterVolumeUpdates bool `mapstructure:"allow_cluster_volume_updates"`
}

// NetworkRequestBodyConfig configures inspection for network write endpoints.
type NetworkRequestBodyConfig struct {
	AllowCustomDrivers     bool `mapstructure:"allow_custom_drivers"`
	AllowSwarmScope        bool `mapstructure:"allow_swarm_scope"`
	AllowIngress           bool `mapstructure:"allow_ingress"`
	AllowAttachable        bool `mapstructure:"allow_attachable"`
	AllowConfigOnly        bool `mapstructure:"allow_config_only"`
	AllowConfigFrom        bool `mapstructure:"allow_config_from"`
	AllowCustomIPAMDrivers bool `mapstructure:"allow_custom_ipam_drivers"`
	AllowCustomIPAMConfig  bool `mapstructure:"allow_custom_ipam_config"`
	AllowIPAMOptions       bool `mapstructure:"allow_ipam_options"`
	AllowDriverOptions     bool `mapstructure:"allow_driver_options"`
	AllowEndpointConfig    bool `mapstructure:"allow_endpoint_config"`
	// AllowedSubnets lists CIDRs for network create. When set, every IPAM
	// config entry (libpod: subnets entry) needs a subnet inside one of them,
	// with its gateway, IP range, auxiliary addresses and lease range inside
	// that subnet, and allow_custom_ipam_config is not consulted. A create
	// with no address config still passes. Empty changes nothing.
	AllowedSubnets []string `mapstructure:"allowed_subnets"`
	// EndpointConfig narrows allow_endpoint_config into independent per-field
	// gates (#186) — see EndpointConfigRequestBodyConfig's doc comment for
	// the field mapping and precedence rules. Only consulted when
	// allow_endpoint_config is false/unset; setting both is a config
	// validation error (validateNetworkEndpointConfig), under the
	// libpod_network key as well as this one. Consulted by both inspector
	// families: the Docker one for POST /networks/*/connect and
	// container-create's EndpointsConfig, the libpod one for
	// POST /libpod/networks/{name}/connect, whose top-level snake_case fields
	// are projected onto EndpointSettings — see filter/libpod_network.go.
	EndpointConfig       EndpointConfigRequestBodyConfig `mapstructure:"endpoint_config"`
	AllowDisconnectForce bool                            `mapstructure:"allow_disconnect_force"`
	// AllowDisableIPv4 permits POST /networks/create with EnableIPv4 explicitly
	// false (Engine API 1.48+). Docker defaults EnableIPv4 to true (unset and
	// true both pass); a client-set false disables IPv4 addressing entirely,
	// an unusual and rarely-intended posture, so it requires this opt-in.
	// Default false.
	AllowDisableIPv4 bool `mapstructure:"allow_disable_ipv4"`
	// AllowDNSServers permits a request to set or remove a network's own DNS
	// resolvers: `network_dns_servers` on POST /libpod/networks/create and
	// the `adddnsservers`/`removednsservers` pair on
	// POST /libpod/networks/{name}/update. This is the mirror image of the
	// Docker-only fields above — Docker networks have no per-network resolver
	// concept and the Engine API has no network-update route at all, so the
	// Docker-compat inspector never consults it and it is meaningful only
	// under the libpod_network key. Default false: repointing an existing
	// network's resolver changes what names resolve to inside every container
	// already attached to it. See filter/libpod_network.go's
	// inspectLibpodUpdate.
	AllowDNSServers bool `mapstructure:"allow_dns_servers"`
	// RequireInternalNetworks requires the network named in
	// POST /networks/{id}/connect (and its EndpointConfig.NetworkID) to resolve,
	// through the daemon, to a network created with internal: true. Either this
	// or container_create.require_internal_networks turns on both the connect
	// check, the Docker container create check and the build check, and the
	// routes they don't cover are refused while either is set. It is meaningful under
	// request_body.network only: the same flag under libpod_network is refused
	// at load. Default false.
	RequireInternalNetworks bool `mapstructure:"require_internal_networks"`
}

// EndpointConfigRequestBodyConfig configures granular per-field admission for
// Docker's EndpointSettings object — the payload carried by both
// POST /networks/*/connect's EndpointConfig and POST /containers/create's
// NetworkingConfig.EndpointsConfig entries (request_body.network's
// allow_endpoint_config governs both, see filter_options.go's cross-wire).
//
// Precedence (#186): request_body.network.allow_endpoint_config: true is the
// legacy whole-object escape hatch and, when set, admits every field
// unchanged — this block is not consulted at all in that case, and setting
// both is rejected at config-load time (validateNetworkEndpointConfig) to
// avoid silent ambiguity. When allow_endpoint_config is false/unset, each
// field below gates independently. EndpointSettings fields with no gate here
// — Links (joining another container's linked alias namespace) and
// DriverOpts — have no individual escape hatch under the granular form:
// they are always denied, fail-closed, unless allow_endpoint_config: true is
// used instead.
type EndpointConfigRequestBodyConfig struct {
	// AllowStaticAddressing permits IPAMConfig.IPv4Address/IPv6Address and the
	// deprecated top-level Gateway/IPAddress/IPPrefixLen/IPv6Gateway/
	// GlobalIPv6Address/GlobalIPv6PrefixLen fields. Default false.
	AllowStaticAddressing bool `mapstructure:"allow_static_addressing"`
	// AllowLinkLocalIPs permits IPAMConfig.LinkLocalIPs, independent of
	// AllowStaticAddressing. Default false.
	AllowLinkLocalIPs bool `mapstructure:"allow_link_local_ips"`
	// AllowMACPinning permits MacAddress — shared by network connect's
	// EndpointConfig and container-create's deprecated top-level MacAddress
	// field. Default false.
	AllowMACPinning bool `mapstructure:"allow_mac_pinning"`
	// AllowGwPriority permits GwPriority (Engine API 1.48+, which network
	// provides the container's default gateway when attached to more than
	// one). Default false.
	AllowGwPriority bool `mapstructure:"allow_gw_priority"`
	// AllowAliases permits Aliases. Default true: this reproduces
	// allow_endpoint_config's long-standing behavior of never gating Aliases
	// at all — Docker Compose sets Aliases: [serviceName] on every endpoint
	// it creates, so denying them by default would break every multi-network
	// Compose recreate. Set explicitly to false to deny Aliases under the
	// granular form; there is no equivalent opt-out under
	// allow_endpoint_config: true, which always admits Aliases.
	AllowAliases bool `mapstructure:"allow_aliases"`
}

// SecretRequestBodyConfig configures inspection for POST /secrets/create.
type SecretRequestBodyConfig struct {
	AllowCustomDrivers   bool `mapstructure:"allow_custom_drivers"`
	AllowTemplateDrivers bool `mapstructure:"allow_template_drivers"`
}

// ConfigRequestBodyConfig configures inspection for POST /configs/create.
type ConfigRequestBodyConfig struct {
	AllowCustomDrivers   bool `mapstructure:"allow_custom_drivers"`
	AllowTemplateDrivers bool `mapstructure:"allow_template_drivers"`
}

// ServiceRequestBodyConfig configures inspection for service create/update.
type ServiceRequestBodyConfig struct {
	// AllowedImages is an opt-in exact reference allowlist; empty is unrestricted.
	// Entries require an explicit registry, repository, and tag or digest.
	AllowedImages              []string `mapstructure:"allowed_images"`
	AllowHostNetwork           bool     `mapstructure:"allow_host_network"`
	AllowedBindMounts          []string `mapstructure:"allowed_bind_mounts"`
	AllowAllRegistries         bool     `mapstructure:"allow_all_registries"`
	AllowOfficial              bool     `mapstructure:"allow_official"`
	AllowedRegistries          []string `mapstructure:"allowed_registries"`
	AllowAllCapabilities       bool     `mapstructure:"allow_all_capabilities"`
	AllowedCapabilities        []string `mapstructure:"allowed_capabilities"`
	AllowSysctls               bool     `mapstructure:"allow_sysctls"`
	RequireNonRootUser         bool     `mapstructure:"require_non_root_user"`
	RequireNumericUser         bool     `mapstructure:"require_numeric_user"`
	RequireNoNewPrivileges     bool     `mapstructure:"require_no_new_privileges"`
	RequireReadonlyRootfs      bool     `mapstructure:"require_readonly_rootfs"`
	RequireDropAllCapabilities bool     `mapstructure:"require_drop_all_capabilities"`
	// DenyUnconfinedSeccomp denies service create/update when
	// ContainerSpec.Privileges.Seccomp.Mode is "unconfined". Default false (opt-in).
	DenyUnconfinedSeccomp bool `mapstructure:"deny_unconfined_seccomp"`
	// DenyCustomSeccompProfiles denies service create/update when
	// ContainerSpec.Privileges.Seccomp.Mode is "custom". A "custom" profile can
	// encode an allow-everything policy equivalent to "unconfined"; enable this
	// alongside deny_unconfined_seccomp for full seccomp confinement enforcement.
	// Default false (opt-in).
	DenyCustomSeccompProfiles bool `mapstructure:"deny_custom_seccomp_profiles"`
	// DenyUnconfinedAppArmor denies service create/update when
	// ContainerSpec.Privileges.AppArmor.Mode is "disabled" (the swarm equivalent
	// of "unconfined" AppArmor). Default false (opt-in).
	DenyUnconfinedAppArmor bool `mapstructure:"deny_unconfined_apparmor"`
	// DenySelinuxDisable denies service create/update when
	// ContainerSpec.Privileges.SELinuxContext.Disable is true — the swarm
	// equivalent of the container-create deny_selinux_disable. Default false (opt-in).
	DenySelinuxDisable bool `mapstructure:"deny_selinux_disable"`
	// DenySelinuxLabelOverride denies service create/update that customizes the
	// SELinux context via ContainerSpec.Privileges.SELinuxContext.{User,Role,Type,
	// Level} — the swarm equivalent of container-create deny_selinux_label_override.
	// Default false (opt-in).
	DenySelinuxLabelOverride bool             `mapstructure:"deny_selinux_label_override"`
	ImageTrust               ImageTrustConfig `mapstructure:"image_trust"`

	// RequireCPULimit / RequireCPULimitHard require
	// TaskTemplate.Resources.Limits.NanoCPUs to be positive on service create,
	// ordinary update, and any spec that could become active via rollback
	// (manual ?rollback=previous or an automatic UpdateConfig.FailureAction:
	// rollback). Scope is deliberately CPU-only, matching the container-create
	// CPU-limit parity this closes; service memory/PIDs parity is deferred.
	// Swarm's TaskTemplate.Resources.Limits has no CpuShares/CpuQuota-style
	// soft/hard split the way containers do, so both flags collapse to the
	// same NanoCPUs>0 predicate — kept as two knobs for schema parity with
	// container_create/container_update so a policy can be mirrored field-name
	// for field-name. RequireCPULimitHard alone is sufficient; it does not
	// require RequireCPULimit. Both default false (opt-in).
	RequireCPULimit     bool `mapstructure:"require_cpu_limit"`
	RequireCPULimitHard bool `mapstructure:"require_cpu_limit_hard"`

	// MaxMemoryBytes caps memory in bytes. Zero disables this ceiling.
	MaxMemoryBytes int64 `mapstructure:"max_memory_bytes"`
	// MaxPids caps the process count. Zero disables this ceiling.
	MaxPids int64 `mapstructure:"max_pids"`
	// MaxNanoCPUs caps CPU time in billionths of a CPU. Zero disables this ceiling.
	MaxNanoCPUs int64 `mapstructure:"max_nano_cpus"`
	// MaxLogBufferBytes caps the non-blocking log buffer in bytes. Zero disables this ceiling.
	MaxLogBufferBytes int64 `mapstructure:"max_log_buffer_bytes"`

	// AllowedLogDrivers is an opt-in allowlist for TaskTemplate.LogDriver. Empty, the default,
	// enforces nothing. An empty driver selects the daemon default and is always
	// allowed. While it is set, the log destination options (syslog-address,
	// gelf-address, fluentd-address, loki-url, splunk-url, awslogs-endpoint,
	// awslogs-credentials-endpoint) are refused unless AllowedLogEndpointOptions
	// lists them: a bare name allows any value, name=value only that exact
	// value. allow_log_path stays a separate gate.
	AllowedLogDrivers         []string `mapstructure:"allowed_log_drivers"`
	AllowedLogEndpointOptions []string `mapstructure:"allowed_log_endpoint_options"`

	// AllowedBindPropagation is container_create's allowlist, held against
	// ContainerSpec.Mounts[].BindOptions.Propagation. A bind that names none is
	// held to dockerd's default, judged against the daemon root of the daemon
	// sockguard talks to. Default empty: off.
	AllowedBindPropagation []string `mapstructure:"allowed_bind_propagation"`

	// DenyPublishedPorts refuses a create that publishes a port: any EndpointSpec.Ports entry, ingress or host mode.
	// Default false.
	DenyPublishedPorts bool `mapstructure:"deny_published_ports"`
	// AllowedPortHostIPs, when set, requires every published port's host IP to
	// be listed. A service has no host IP field and a published port binds every interface on every node, so with this set any published port is refused unless 0.0.0.0 is listed.
	// Default empty: any host IP.
	AllowedPortHostIPs []string `mapstructure:"allowed_port_host_ips"`
	// AllowedNetworks, when set, requires every network the service joins to
	// resolve, through the daemon, to a listed network name. A network named
	// by ID or ID prefix is checked by the name it resolves to. "none" always
	// passes, "host" stays under allow_host_network, and a mode that joins an
	// existing namespace (container:<id>, ns:<path>, slirp4netns, pasta) is
	// refused. On update, the spec a rollback would re-apply is checked as well. Default empty: any network.
	AllowedNetworks []string `mapstructure:"allowed_networks"`
}

// SwarmRequestBodyConfig configures inspection for swarm writes.
type SwarmRequestBodyConfig struct {
	AllowForceNewCluster          bool     `mapstructure:"allow_force_new_cluster"`
	AllowExternalCA               bool     `mapstructure:"allow_external_ca"`
	AllowedJoinRemoteAddrs        []string `mapstructure:"allowed_join_remote_addrs"`
	AllowTokenRotation            bool     `mapstructure:"allow_token_rotation"`
	AllowManagerUnlockKeyRotation bool     `mapstructure:"allow_manager_unlock_key_rotation"`
	AllowAutoLockManagers         bool     `mapstructure:"allow_auto_lock_managers"`
	AllowSigningCAUpdate          bool     `mapstructure:"allow_signing_ca_update"`
	AllowUnlock                   bool     `mapstructure:"allow_unlock"`
	AllowDefaultAddrPool          bool     `mapstructure:"allow_default_addr_pool"`
	// AllowedListenAddrs, AllowedAdvertiseAddrs, AllowedDataPathAddrs and
	// AllowedDataPathPorts limit what POST /swarm/init and /swarm/join may
	// choose for this node. Listen and advertise entries are an IP address or
	// interface name with an optional port (2377 when omitted); data path
	// entries take no port. The port list applies to init, the only route that
	// takes one. A data path address that's omitted is checked as the
	// advertise address, and an omitted advertise address as whatever the
	// listen address gives it. A data path port of 0 or none is checked as
	// 4789. What the daemon picks itself passes. Default empty: no restriction.
	AllowedListenAddrs    []string `mapstructure:"allowed_listen_addrs"`
	AllowedAdvertiseAddrs []string `mapstructure:"allowed_advertise_addrs"`
	AllowedDataPathAddrs  []string `mapstructure:"allowed_data_path_addrs"`
	AllowedDataPathPorts  []int    `mapstructure:"allowed_data_path_ports"`
}

// NodeRequestBodyConfig configures inspection for POST /nodes/*/update.
type NodeRequestBodyConfig struct {
	AllowNameChange         bool     `mapstructure:"allow_name_change"`
	AllowRoleChange         bool     `mapstructure:"allow_role_change"`
	AllowAvailabilityChange bool     `mapstructure:"allow_availability_change"`
	AllowLabelMutation      bool     `mapstructure:"allow_label_mutation"`
	AllowedLabelKeys        []string `mapstructure:"allowed_label_keys"`
}

// PluginRequestBodyConfig configures inspection for plugin write endpoints.
type PluginRequestBodyConfig struct {
	AllowHostNetwork      bool     `mapstructure:"allow_host_network"`
	AllowHostIPC          bool     `mapstructure:"allow_host_ipc"`
	AllowHostPID          bool     `mapstructure:"allow_host_pid"`
	AllowAllDevices       bool     `mapstructure:"allow_all_devices"`
	AllowedBindMounts     []string `mapstructure:"allowed_bind_mounts"`
	AllowedDevices        []string `mapstructure:"allowed_devices"`
	AllowAllCapabilities  bool     `mapstructure:"allow_all_capabilities"`
	AllowedCapabilities   []string `mapstructure:"allowed_capabilities"`
	AllowAllRegistries    bool     `mapstructure:"allow_all_registries"`
	AllowOfficial         bool     `mapstructure:"allow_official"`
	AllowedRegistries     []string `mapstructure:"allowed_registries"`
	AllowedSetEnvPrefixes []string `mapstructure:"allowed_set_env_prefixes"`
}

// BuildkitRequestBodyConfig configures sockguard's BuildKit gRPC mediation
// policy (issue #185) for the two opaque tunnel endpoints POST /session and
// POST /grpc. As of phase 1 this is schema and policy ONLY — there is no
// runtime mediator yet, so a configured block still results in both
// endpoints being denied at request time (see
// filter.buildkitPolicy.inspect); the policy this struct describes is what
// later phases will actually enforce once the h2c-terminating mediator
// exists.
//
// Presence, not an "enabled" flag, is what matters: an absent block (the
// Go zero value, identical to what a config that never mentions "buildkit:"
// at all decodes to) denies /session and /grpc internally even when an
// outer HTTP rule allows them. Every leaf below follows the same
// "empty/false allowed_* = deny" convention as the rest of RequestBodyConfig
// — see e.g. ImagePullRequestBodyConfig.AllowedRegistries.
//
// Works at the top level (RequestBodyConfig here) and per client profile
// (ClientProfileConfig.RequestBody carries the identical type) exactly like
// every other request_body.* block; there is no merge between the two —
// see ClientProfileConfig's doc comment.
type BuildkitRequestBodyConfig struct {
	// Control gates moby.buildkit.v1.Control, reached over POST /grpc.
	Control BuildkitControlRequestBodyConfig `mapstructure:"control"`
	// Session gates the services buildkitd calls back into the client for,
	// reached over POST /session.
	Session BuildkitSessionRequestBodyConfig `mapstructure:"session"`
}

// BuildkitControlRequestBodyConfig gates moby.buildkit.v1.Control's Solve/
// Status/Info/ListWorkers RPCs. Every other Control method (Prune,
// DiskUsage, ListenBuildHistory, UpdateBuildHistory, the nested
// Control/Session bidirectional stream) has no enabling knob at all in
// v1.7 — see buildkitproxy.DeniedExamples — matching the #185 sign-off's
// "hard-deny the rest, no enabling knobs" compatibility boundary.
type BuildkitControlRequestBodyConfig struct {
	// AllowInfo permits the Control/Info RPC (buildkit version metadata).
	// The request carries no policy-relevant field and is forwarded
	// unchanged; the daemon's response is filtered against
	// buildkitproxy's field allowlist before the client sees it. Default
	// false.
	AllowInfo bool `mapstructure:"allow_info"`
	// AllowListWorkers permits the Control/ListWorkers RPC (worker
	// metadata). Same shape as AllowInfo: the request is forwarded
	// unchanged, and the response has the daemon's worker labels, GC
	// policy and CDI device inventory stripped before relay. Default
	// false.
	AllowListWorkers bool `mapstructure:"allow_list_workers"`
	// AllowStatus permits the mediated Control/Status RPC. Once the
	// mediator exists, a Status call is only ever admitted for a Ref that
	// belongs to a Solve already admitted on the same client/profile (#185
	// synthesis) — there is no independent allowlist here because Status
	// has nothing to allowlist beyond that ownership check. Default false.
	AllowStatus bool `mapstructure:"allow_status"`
	// Solve gates the mediated Control/Solve RPC.
	Solve BuildkitSolveRequestBodyConfig `mapstructure:"solve"`
}

// BuildkitSolveRequestBodyConfig gates moby.buildkit.v1.Control/Solve.
//
// Deliberately has no allow_run_instructions/allow_host_network/
// allow_remote_context fields of its own: per the #185 synthesis, "the
// existing request_body.build knobs ... apply to both classic /build and
// BuildKit Solve" — BuildRequestBodyConfig's AllowHostNetwork/
// AllowRemoteContext are reused verbatim (threaded through by
// BuildkitRequestBodyConfig.ToPolicy, which takes the sibling
// request_body.build block as a parameter for exactly this reuse), the same
// way network.allow_endpoint_config (not a duplicate
// container_create.allow_endpoint_config) governs both network connect and
// container-create's embedded EndpointsConfig. Duplicating those flags here
// would let an operator widen one path and forget the other.
//
// AllowRunInstructions has NO Phase 3 (issue #185) equivalent at all: unlike
// classic POST /build, a dockerfile.v0-frontend Solve never puts the
// Dockerfile's RUN instructions in the SolveRequest message itself — see
// buildkitproxy.SolvePolicy's doc comment for why that is out of scope until
// the file-sync mediation phase.
//
// The allowlists below (AllowedCacheImportTypes onward) are new in Phase 3:
// once policy.go's mediator decodes a Solve, it validates
// SolveRequest.Cache's imports/exports and SolveRequest.Exporters against
// them — empty = deny, the standard RequestBodyConfig convention.
type BuildkitSolveRequestBodyConfig struct {
	// Allow permits the Control/Solve RPC at all. Default false.
	Allow bool `mapstructure:"allow"`
	// AllowFrontendGateway permits external frontend RPCs tied to an active
	// Solve and checked against that build's original policy. Default false.
	AllowFrontendGateway bool `mapstructure:"allow_frontend_gateway"`
	// AllowedExecDigests approves exact raw-LLB ExecOp bytes while the sibling
	// allow_run_instructions flag is false. Entries are lowercase sha256 digests.
	AllowedExecDigests []string `mapstructure:"allowed_exec_digests"`

	// AllowedCacheImportTypes/AllowedCacheExportTypes gate the "Type" of each
	// entry in a Solve's Cache.Imports/.Exports (e.g. "registry", "local",
	// "gha", "s3", "inline"). Default empty (deny all).
	AllowedCacheImportTypes []string `mapstructure:"allowed_cache_import_types"`
	AllowedCacheExportTypes []string `mapstructure:"allowed_cache_export_types"`
	// AllowedCacheRegistries gates the registry host of a "registry"-typed
	// cache import/export's ref attribute — shared between imports and
	// exports since both name the same kind of remote cache manifest
	// location. Default empty (deny all).
	AllowedCacheRegistries []string `mapstructure:"allowed_cache_registries"`

	// AllowedExporters gates the "Type" of each entry in a Solve's Exporters
	// (e.g. "image", "oci", "docker", "local", "tar"). Default empty (deny
	// all).
	AllowedExporters []string `mapstructure:"allowed_exporters"`
	// AllowedExporterRegistries gates the registry host an "image"-typed
	// exporter pushes to. Default empty (deny all).
	AllowedExporterRegistries []string `mapstructure:"allowed_exporter_registries"`
}

// BuildkitSessionRequestBodyConfig gates the services buildkitd calls back
// into the client for over POST /session. moby.buildkit.v1.frontend.LLBBridge,
// moby.exporter.v1.Exporter, and
// moby.buildkit.v1.sourcepolicy.policysession.PolicyVerifier have no
// enabling knob at all — see buildkitproxy.DeniedExamples.
type BuildkitSessionRequestBodyConfig struct {
	// Health permits the passthrough grpc.health.v1.Health/{Check,Watch}
	// RPCs. Default false. control.solve.allow admits Check on /session
	// without it, since buildkitd closes a session that stops answering.
	Health bool `mapstructure:"health"`
	// Auth gates moby.filesync.v1.Auth's four RPCs (Credentials,
	// FetchToken, GetTokenAuthority, VerifyTokenAuthority) — "Auth/*" in
	// the #185 synthesis; one Allow flag governs all four, since a client
	// implementation cannot meaningfully use one without the others.
	Auth BuildkitAuthRequestBodyConfig `mapstructure:"auth"`
	// Secrets gates moby.buildkit.secrets.v1.Secrets/GetSecret.
	Secrets BuildkitSecretsRequestBodyConfig `mapstructure:"secrets"`
	// SSH gates moby.sshforward.v1.SSH's CheckAgent and ForwardAgent RPCs —
	// "SSH/{CheckAgent,ForwardAgent}" in the #185 synthesis.
	SSH BuildkitSSHRequestBodyConfig `mapstructure:"ssh"`
	// FileSync gates moby.filesync.v1.FileSync/DiffCopy.
	// FileSync/TarStream has no enabling knob — see
	// buildkitproxy.DeniedExamples.
	FileSync BuildkitFileSyncRequestBodyConfig `mapstructure:"file_sync"`
	// FileSend gates moby.filesync.v1.FileSend/DiffCopy.
	FileSend BuildkitFileSendRequestBodyConfig `mapstructure:"file_send"`
	// Upload gates moby.upload.v1.Upload/Pull.
	Upload BuildkitUploadRequestBodyConfig `mapstructure:"upload"`
}

// BuildkitAuthRequestBodyConfig gates moby.filesync.v1.Auth. Per the #185
// synthesis ("registry/realm/scope allowlists"), once the mediator exists a
// call is admitted only when its registry host, realm, and scope each match
// one of the corresponding allowlists below (empty = deny, the standard
// RequestBodyConfig convention) — Allow alone does not admit every host.
type BuildkitAuthRequestBodyConfig struct {
	Allow             bool     `mapstructure:"allow"`
	AllowedRegistries []string `mapstructure:"allowed_registries"`
	AllowedRealms     []string `mapstructure:"allowed_realms"`
	AllowedScopes     []string `mapstructure:"allowed_scopes"`
}

// BuildkitSecretsRequestBodyConfig gates
// moby.buildkit.secrets.v1.Secrets/GetSecret. Per the #185 synthesis
// ("exact ID allowlists"), once the mediator exists a call is admitted only
// when its secret ID exactly matches an entry in AllowedIDs (empty = deny).
type BuildkitSecretsRequestBodyConfig struct {
	Allow      bool     `mapstructure:"allow"`
	AllowedIDs []string `mapstructure:"allowed_ids"`
}

// BuildkitSSHRequestBodyConfig gates moby.sshforward.v1.SSH. Per the #185
// synthesis ("exact ID allowlists"), once the mediator exists a call is
// admitted only when its SSH agent ID exactly matches an entry in
// AllowedIDs (empty = deny).
type BuildkitSSHRequestBodyConfig struct {
	Allow      bool     `mapstructure:"allow"`
	AllowedIDs []string `mapstructure:"allowed_ids"`
}

// BuildkitFileSyncRequestBodyConfig gates moby.filesync.v1.FileSync/DiffCopy.
// The Dockerfile hold-and-inspect behavior the #185 synthesis describes
// reuses request_body.build's allow_run_instructions (threaded through by
// BuildkitRequestBodyConfig.ToPolicy into buildkitproxy.SolvePolicy, the
// same way request_body.build's allow_host_network/allow_remote_context are
// reused for Solve — see BuildkitSolveRequestBodyConfig's doc comment); this
// block has no allow_run_instructions field of its own for the identical
// "don't let an operator widen one path and forget the other" reason. The
// four caps below are Phase 5's own per-profile override of
// buildkitproxy.Limits' hardcoded FileSync ceilings — zero (unset) leaves
// the hardcoded default in place; see buildkitproxy.FileSyncPolicy's doc
// comment for that zero-means-default convention.
type BuildkitFileSyncRequestBodyConfig struct {
	Allow bool `mapstructure:"allow"`
	// MaxFiles caps the number of files/dirs a single FileSync/DiffCopy
	// stream may declare. Zero uses buildkitproxy.Limits.MaxFileSyncFiles.
	MaxFiles int `mapstructure:"max_files"`
	// MaxTotalBytes caps the cumulative bytes relayed across an entire
	// FileSync/DiffCopy stream. Zero uses
	// buildkitproxy.Limits.MaxFileSyncTotalBytes.
	MaxTotalBytes int64 `mapstructure:"max_total_bytes"`
	// MaxPathLength caps the byte length of any single file path or symlink
	// target. Zero uses buildkitproxy.Limits.MaxFileSyncPathLength.
	MaxPathLength int `mapstructure:"max_path_length"`
	// MaxFileBytes caps the bytes belonging to any ONE file within a
	// FileSync/DiffCopy stream, including the Dockerfile hold-and-inspect
	// buffer. Zero uses buildkitproxy.Limits.MaxFileSyncFileBytes.
	MaxFileBytes int64 `mapstructure:"max_file_bytes"`
}

// BuildkitFileSendRequestBodyConfig gates moby.filesync.v1.FileSend/DiffCopy.
// FileSend content is never inspected — only capped; see
// buildkitproxy.rawByteCapValidator's doc comment for why.
type BuildkitFileSendRequestBodyConfig struct {
	Allow bool `mapstructure:"allow"`
	// MaxBytes caps the cumulative bytes relayed for a single FileSend/
	// DiffCopy stream. Zero uses buildkitproxy.Limits.MaxFileSendBytes.
	MaxBytes int64 `mapstructure:"max_bytes"`
}

// BuildkitUploadRequestBodyConfig gates moby.upload.v1.Upload/Pull. Upload
// content is never inspected — only capped.
type BuildkitUploadRequestBodyConfig struct {
	Allow bool `mapstructure:"allow"`
	// MaxBytes caps the cumulative bytes relayed for a single Upload/Pull
	// stream. Zero uses buildkitproxy.Limits.MaxUploadBytes.
	MaxBytes int64 `mapstructure:"max_bytes"`
}

// ClientsConfig configures coarse per-client access controls.
type ClientsConfig struct {
	AllowedCIDRs    []string                    `mapstructure:"allowed_cidrs"`
	ContainerLabels ClientContainerLabelsConfig `mapstructure:"container_labels"`
	DefaultProfile  string                      `mapstructure:"default_profile"`
	// EndStreamsWithCredential ends the open streams a header credential
	// admitted when that credential expires or a reload removes it: follows,
	// events, waits, attach, exec, builds and BuildKit tunnels. Transfers and
	// changes run to completion. Off by default.
	EndStreamsWithCredential  bool                                       `mapstructure:"end_streams_with_credential"`
	SourceIPProfiles          []ClientSourceIPProfileAssignmentConfig    `mapstructure:"source_ip_profiles"`
	ClientCertificateProfiles []ClientCertificateProfileAssignmentConfig `mapstructure:"client_certificate_profiles"`
	UnixPeerProfiles          []ClientUnixPeerProfileAssignmentConfig    `mapstructure:"unix_peer_profiles"`
	// HeaderCredentialProfiles maps client credentials, presented in the
	// X-Sockguard-Credential header, to named client profiles. Only digests are
	// stored. A presented credential outranks every other selector and is never
	// ignored: it selects its profile or the request is denied.
	HeaderCredentialProfiles []ClientHeaderCredentialProfileConfig `mapstructure:"header_credential_profiles"`
	Profiles                 []ClientProfileConfig                 `mapstructure:"profiles"`
	// GlobalConcurrency configures a system-wide priority-aware concurrency
	// gate shared across all profiles. Nil disables it.
	GlobalConcurrency *GlobalConcurrencyConfig `mapstructure:"global_concurrency"`
}

// GlobalConcurrencyConfig configures the system-wide concurrency cap that
// gates admission via per-profile priority shares (low=50%, normal=80%,
// high=100% of MaxInflight). Profiles below their priority's threshold are
// admitted; above it they receive 429 with reason `priority_floor`. The
// per-profile concurrency cap still applies on top of this gate.
type GlobalConcurrencyConfig struct {
	// MaxInflight is the system-wide ceiling on simultaneous in-flight
	// requests. Must be > 0.
	MaxInflight int64 `mapstructure:"max_inflight"`
}

// ClientContainerLabelsConfig configures opt-in per-client ACLs loaded from
// the calling container's labels after resolving the caller by source IP.
type ClientContainerLabelsConfig struct {
	Enabled     bool   `mapstructure:"enabled"`
	LabelPrefix string `mapstructure:"label_prefix"`
}

// ClientSourceIPProfileAssignmentConfig maps one or more source CIDRs to a
// named client profile.
type ClientSourceIPProfileAssignmentConfig struct {
	Profile string   `mapstructure:"profile"`
	CIDRs   []string `mapstructure:"cidrs"`
}

// ClientCertificateProfileAssignmentConfig maps one or more mTLS client
// certificate common names to a named client profile.
type ClientCertificateProfileAssignmentConfig struct {
	Profile             string   `mapstructure:"profile"`
	CommonNames         []string `mapstructure:"common_names"`
	DNSNames            []string `mapstructure:"dns_names"`
	IPAddresses         []string `mapstructure:"ip_addresses"`
	URISANs             []string `mapstructure:"uri_sans"`
	SPIFFEIDs           []string `mapstructure:"spiffe_ids"`
	PublicKeySHA256Pins []string `mapstructure:"public_key_sha256_pins"`
}

// ClientUnixPeerProfileAssignmentConfig maps one or more unix peer
// credential selectors to a named client profile.
type ClientUnixPeerProfileAssignmentConfig struct {
	Profile string   `mapstructure:"profile"`
	UIDs    []uint32 `mapstructure:"uids"`
	GIDs    []uint32 `mapstructure:"gids"`
	PIDs    []int32  `mapstructure:"pids"`
}

// ClientHeaderCredentialProfileConfig maps a set of header credentials to a
// named client profile. Several entries may name the same profile.
type ClientHeaderCredentialProfileConfig struct {
	Profile     string                         `mapstructure:"profile"`
	Credentials []ClientHeaderCredentialConfig `mapstructure:"credentials"`
}

// ClientHeaderCredentialConfig is one credential: its public id, the SHA-256
// digest of the whole credential string, and an optional expiry. The digest is
// not a secret.
type ClientHeaderCredentialConfig struct {
	ID string `mapstructure:"id"`
	// SHA256 is the lowercase hex SHA-256 of the credential string, with an
	// optional "sha256:" prefix.
	SHA256 string `mapstructure:"sha256"`
	// Expires is an optional RFC 3339 time with an offset. Checked on every
	// request, so an expiry takes effect without a reload.
	Expires string `mapstructure:"expires"`

	// expiresWrittenEmpty records that the YAML spelled expires: "". That is an
	// error, unlike an omitted or null expires, which means no expiry. Set by
	// the loader; never read from the document.
	expiresWrittenEmpty bool
}

// Limits on header credentials, as sanity bounds.
const (
	MaxHeaderCredentialsPerEntry = 8
	MaxHeaderCredentialsTotal    = 4096
)

// ClientProfileConfig defines a named per-client request policy profile.
//
// Mode is the rollout posture for the profile's deny decisions. One of
// "enforce" (default), "warn", or "audit". See RolloutMode for semantics.
type ClientProfileConfig struct {
	Name        string                      `mapstructure:"name"`
	Mode        string                      `mapstructure:"mode"`
	Response    ClientProfileResponseConfig `mapstructure:"response"`
	RequestBody RequestBodyConfig           `mapstructure:"request_body"`
	Rules       []RuleConfig                `mapstructure:"rules"`
	Limits      LimitsConfig                `mapstructure:"limits"`
	// Ownership overrides the root ownership block for requests this profile
	// selects. Unset fields inherit the root values.
	Ownership ClientProfileOwnershipConfig `mapstructure:"ownership"`

	// Profile request-body blocks live inside a slice, so Viper does not apply
	// Config's reflected leaf defaults or root-level endpoint_config provenance
	// tracking to them. Load/LoadBytes fill these two flags from a defaults-free
	// decode of the raw profile list before validation.
	explicitNetworkEndpointConfig       bool
	explicitLibpodNetworkEndpointConfig bool
}

// LimitsConfig groups per-profile rate-limit and concurrency-cap settings.
// Both sub-blocks are optional; omitting both disables all limiting for the
// profile, preserving backward compatibility with pre-v0.7.0 configurations.
type LimitsConfig struct {
	// Rate configures token-bucket rate limiting. Omit to disable.
	Rate *RateLimitConfig `mapstructure:"rate"`
	// Concurrency configures the simultaneous-request cap. Omit to disable.
	Concurrency *ConcurrencyConfig `mapstructure:"concurrency"`
	// Priority is the profile's tier for the system-wide priority-aware
	// fairness gate (see clients.global_concurrency). One of "low", "normal",
	// or "high"; empty defaults to "normal". The field is honored only when
	// clients.global_concurrency is configured.
	Priority string `mapstructure:"priority"`
}

// RateLimitConfig configures a token-bucket rate limiter.
//
// TokensPerSecond is the continuous refill rate. Burst is the bucket capacity
// (maximum tokens that may accumulate). If Burst is zero it defaults to
// max(1, TokensPerSecond) (smooth rate with no burst allowance, and never less
// than one request's cost). An explicit Burst below 1 or below TokensPerSecond
// is invalid — startup fails with a clear error.
//
// EndpointCosts optionally weights specific endpoints higher than the default
// 1 token per request. Use it to apply tighter budgets to expensive Docker
// operations such as build, image pull, and exec without lowering the base
// rate for every endpoint.
type RateLimitConfig struct {
	TokensPerSecond float64              `mapstructure:"tokens_per_second"`
	Burst           float64              `mapstructure:"burst"`
	EndpointCosts   []EndpointCostConfig `mapstructure:"endpoint_costs"`
}

// EndpointCostConfig assigns a per-request token cost to endpoints matching
// the given path glob (and optional HTTP method set).
//
// Path uses the same glob dialect as filter rules and is matched against the
// normalized request path (Docker API version prefix stripped). Methods is
// optional; an empty slice matches all methods. Cost must be >= 1 and may
// not exceed the effective burst capacity. First match in declaration order
// wins; unmatched requests cost 1 token.
type EndpointCostConfig struct {
	Path    string   `mapstructure:"path"`
	Methods []string `mapstructure:"methods"`
	Cost    float64  `mapstructure:"cost"`
}

// ConcurrencyConfig configures the per-client concurrent-request cap.
type ConcurrencyConfig struct {
	// MaxInflight is the maximum number of simultaneous in-flight requests
	// allowed for a single client. Must be > 0.
	MaxInflight int64 `mapstructure:"max_inflight"`
	// MaxStreams caps the open-ended streams (events, followed logs, streaming
	// stats, wait, attach, exec start) one profile may hold open at once. Those
	// requests skip max_inflight and the global gate so a few `docker events`
	// or `logs -f` sessions cannot exhaust them, which makes this the bound on
	// them instead. Build, prune, pull/push/load and export/archive are not
	// streams and keep counting against max_inflight. The count is per profile,
	// so clients sharing a profile (or the anonymous bucket) share the cap, and
	// total streams are bounded per profile rather than globally. Unset
	// defaults to 32; 0 disables the cap.
	MaxStreams *int64 `mapstructure:"max_streams"`
}

// ClientProfileResponseConfig configures per-profile visibility control on
// Docker read endpoints.
type ClientProfileResponseConfig struct {
	// DenyVerbosity overrides response.deny_verbosity for the refusals made
	// after this profile is selected: "minimal", "code" or "verbose". Unset or
	// empty inherits the root value, and a set value can raise or lower the
	// detail. The --deny-verbosity flag and SOCKGUARD_RESPONSE_DENY_VERBOSITY
	// set the root value only, so this still wins over them.
	DenyVerbosity         string   `mapstructure:"deny_verbosity"`
	VisibleResourceLabels []string `mapstructure:"visible_resource_labels"`
	// NamePatterns is a per-profile glob pattern list matched against container
	// names and image short names. See ResponseConfig.NamePatterns.
	NamePatterns []string `mapstructure:"name_patterns"`
	// ImagePatterns is a per-profile glob pattern list matched against container
	// Image fields and image RepoTags. See ResponseConfig.ImagePatterns.
	ImagePatterns []string `mapstructure:"image_patterns"`
	// VisibleNetworks is a per-profile network-name list. See
	// ResponseConfig.VisibleNetworks.
	VisibleNetworks []string `mapstructure:"visible_networks"`
	// The Redact* overrides replace the matching root response.redact_* value
	// for requests this profile serves. nil inherits the root value; a set
	// value wins in either direction, so a profile can turn a redaction off
	// (Portainer needing env) or on (root off, one consumer hardened). See
	// ResponseConfig.RedactionSettings and ClientProfileResponseConfig.ApplyRedaction.
	RedactContainerEnv    *bool `mapstructure:"redact_container_env"`
	RedactMountPaths      *bool `mapstructure:"redact_mount_paths"`
	RedactNetworkTopology *bool `mapstructure:"redact_network_topology"`
	RedactSensitiveData   *bool `mapstructure:"redact_sensitive_data"`
	RedactHostTopology    *bool `mapstructure:"redact_host_topology"`
}

// RedactionSettings is the resolved on/off state of the five response
// redactions for one scope: the root, or a profile's root-merged view.
type RedactionSettings struct {
	ContainerEnv    bool
	MountPaths      bool
	NetworkTopology bool
	SensitiveData   bool
	HostTopology    bool
}

// RedactionSettings returns the root redaction state.
func (c ResponseConfig) RedactionSettings() RedactionSettings {
	return RedactionSettings{
		ContainerEnv:    c.RedactContainerEnv,
		MountPaths:      c.RedactMountPaths,
		NetworkTopology: c.RedactNetworkTopology,
		SensitiveData:   c.RedactSensitiveData,
		HostTopology:    c.RedactHostTopology,
	}
}

// ApplyRedaction returns base with this profile's non-nil overrides applied.
func (p ClientProfileResponseConfig) ApplyRedaction(base RedactionSettings) RedactionSettings {
	override := func(dst *bool, v *bool) {
		if v != nil {
			*dst = *v
		}
	}
	override(&base.ContainerEnv, p.RedactContainerEnv)
	override(&base.MountPaths, p.RedactMountPaths)
	override(&base.NetworkTopology, p.RedactNetworkTopology)
	override(&base.SensitiveData, p.RedactSensitiveData)
	override(&base.HostTopology, p.RedactHostTopology)
	return base
}

// redactionKeys pairs each setting with its config key, in a fixed order.
func (s RedactionSettings) redactionKeys() [5]struct {
	key string
	on  bool
} {
	return [5]struct {
		key string
		on  bool
	}{
		{"redact_container_env", s.ContainerEnv},
		{"redact_mount_paths", s.MountPaths},
		{"redact_network_topology", s.NetworkTopology},
		{"redact_sensitive_data", s.SensitiveData},
		{"redact_host_topology", s.HostTopology},
	}
}

// EnabledKeys lists the config keys of the redactions that are on.
func (s RedactionSettings) EnabledKeys() []string {
	var keys []string
	for _, k := range s.redactionKeys() {
		if k.on {
			keys = append(keys, k.key)
		}
	}
	return keys
}

// DisabledRelativeTo lists the config keys of redactions that are off in s but
// on in root, in a fixed order.
func (s RedactionSettings) DisabledRelativeTo(root RedactionSettings) []string {
	var keys []string
	rk := root.redactionKeys()
	for i, k := range s.redactionKeys() {
		if rk[i].on && !k.on {
			keys = append(keys, k.key)
		}
	}
	return keys
}

// OwnershipConfig configures per-proxy resource ownership labeling and
// enforcement.
type OwnershipConfig struct {
	Owner              string `mapstructure:"owner"`
	LabelKey           string `mapstructure:"label_key"`
	AllowUnownedImages bool   `mapstructure:"allow_unowned_images"`
	// AllowCrossOwnerNamespaceSharing restores the pre-v1.5 pass-through
	// behavior for POST /containers/create when Owner is configured. By
	// default (false — a security-relevant default, see CHANGELOG),
	// sockguard resolves every HostConfig.NetworkMode/PidMode/IpcMode/
	// UTSMode/UsernsMode/CgroupnsMode "container:<ref>" namespace-sharing
	// target and denies the request if the referenced container belongs to a
	// different owner — joining a foreign container's namespace is a full
	// cross-tenant compromise (shared sockets, process visibility, shared
	// /dev/shm), strictly worse than the access ownership already gates on
	// every other endpoint. Set true to restore the old unchecked behavior.
	// Same-owner refs always pass; an unlabeled target is treated as untrusted
	// and denied too (consistent with every other container-targeting
	// ownership check), so only a same-owner ref is allowed when this is false.
	AllowCrossOwnerNamespaceSharing bool `mapstructure:"allow_cross_owner_namespace_sharing"`
	// InsecureAllowWeakOwnerSelection acknowledges that a client profile
	// carrying its own ownership.owner (or scope: all) may be selected by a
	// weak selector: clients.source_ip_profiles or clients.default_profile.
	// A source IP on a shared bridge is spoofable by any container on it, and
	// default_profile is what every unmatched client gets, so by default the
	// validator refuses that combination. Setting this true accepts it for
	// per-profile owners. It never admits scope: all on a weak selector.
	InsecureAllowWeakOwnerSelection bool `mapstructure:"insecure_allow_weak_owner_selection"`
	// ImplicitVolumes is what a container create does with a named volume it
	// references that does not exist yet: "deny" (the default, also the empty
	// string) refuses it with a 404, "create" has the proxy create the volume
	// with the owner label before forwarding the container create, the way
	// Docker would have created it implicitly. See OwnershipImplicitVolumesCreate.
	ImplicitVolumes string `mapstructure:"implicit_volumes"`
	// ImplicitVolumeNames limits which missing volume names implicit_volumes:
	// create will create. Each entry is a glob matched against the whole name,
	// where `*` is any run of characters. Unset or empty keeps the default:
	// any missing name is created. When set, a missing name that matches no
	// entry is refused exactly as if implicit_volumes were deny. Existing
	// volumes are unaffected. Requires implicit_volumes: create.
	ImplicitVolumeNames []string `mapstructure:"implicit_volume_names"`
}

const (
	// OwnershipImplicitVolumesDeny refuses a container create that names a
	// named volume nothing holds. It is the default.
	OwnershipImplicitVolumesDeny = "deny"
	// OwnershipImplicitVolumesCreate has the proxy create such a volume,
	// stamped with the owner label, before the container create is forwarded.
	OwnershipImplicitVolumesCreate = "create"
)

// ClientProfileOwnershipConfig is a client profile's ownership override.
// Every field is optional and an unset field inherits the root ownership
// block. label_key is deliberately absent: it stays one key per instance, so
// no profile can stamp resources another profile's filter never looks at.
type ClientProfileOwnershipConfig struct {
	// Owner is a pointer so "unset" (inherit ownership.owner) and an explicit
	// empty string (refused by validation) are distinguishable.
	Owner                           *string `mapstructure:"owner"`
	AllowUnownedImages              *bool   `mapstructure:"allow_unowned_images"`
	AllowCrossOwnerNamespaceSharing *bool   `mapstructure:"allow_cross_owner_namespace_sharing"`
	// ImplicitVolumes overrides ownership.implicit_volumes. A pointer so unset
	// inherits the root value.
	ImplicitVolumes *string `mapstructure:"implicit_volumes"`
	// ImplicitVolumeNames overrides ownership.implicit_volume_names. Unset
	// inherits the root list; an explicit empty list lifts the root
	// restriction for this profile.
	ImplicitVolumeNames []string `mapstructure:"implicit_volume_names"`
	// Scope is "" (the profile's own owner) or "all" (every owner's
	// resources are visible and actionable; creates are still stamped with
	// the effective owner).
	Scope string `mapstructure:"scope"`
}

// OwnershipScopeAll is the ClientProfileOwnershipConfig.Scope value that
// lifts owner scoping for a profile.
const OwnershipScopeAll = "all"

// EffectiveOwnership is the ownership a request runs under after a profile's
// override is merged over the root ownership block.
type EffectiveOwnership struct {
	Owner                           string
	AllowUnownedImages              bool
	AllowCrossOwnerNamespaceSharing bool
	// ImplicitVolumes is "deny" or "create", never empty.
	ImplicitVolumes string
	// ImplicitVolumeNames is the glob allowlist for implicitly created
	// volumes; empty means any name.
	ImplicitVolumeNames []string
	AllOwners           bool
}

// EffectiveOwnership merges profile over the root ownership block. A nil
// profile yields the root values.
func (c *Config) EffectiveOwnership(profile *ClientProfileConfig) EffectiveOwnership {
	eff := EffectiveOwnership{
		Owner:                           c.Ownership.Owner,
		AllowUnownedImages:              c.Ownership.AllowUnownedImages,
		AllowCrossOwnerNamespaceSharing: c.Ownership.AllowCrossOwnerNamespaceSharing,
		ImplicitVolumes:                 normalizeImplicitVolumes(c.Ownership.ImplicitVolumes),
		ImplicitVolumeNames:             slices.Clone(c.Ownership.ImplicitVolumeNames),
	}
	if profile == nil {
		return eff
	}
	o := profile.Ownership
	if o.Owner != nil {
		eff.Owner = *o.Owner
	}
	if o.AllowUnownedImages != nil {
		eff.AllowUnownedImages = *o.AllowUnownedImages
	}
	if o.AllowCrossOwnerNamespaceSharing != nil {
		eff.AllowCrossOwnerNamespaceSharing = *o.AllowCrossOwnerNamespaceSharing
	}
	if o.ImplicitVolumes != nil {
		eff.ImplicitVolumes = normalizeImplicitVolumes(*o.ImplicitVolumes)
	}
	if o.ImplicitVolumeNames != nil {
		eff.ImplicitVolumeNames = slices.Clone(o.ImplicitVolumeNames)
	}
	eff.AllOwners = o.Scope == OwnershipScopeAll
	return eff
}

// normalizeImplicitVolumes maps the unset value to the default.
func normalizeImplicitVolumes(v string) string {
	if v == "" {
		return OwnershipImplicitVolumesDeny
	}
	return v
}

// OwnershipActive reports whether the root or any client profile has an
// effective owner, i.e. whether owner scoping is in force for some request.
func (c *Config) OwnershipActive() bool {
	if c.Ownership.Owner != "" {
		return true
	}
	for i := range c.Clients.Profiles {
		if c.EffectiveOwnership(&c.Clients.Profiles[i]).Owner != "" {
			return true
		}
	}
	return false
}

// HealthConfig configures the health check endpoint.
type HealthConfig struct {
	Enabled   bool                  `mapstructure:"enabled"`
	Path      string                `mapstructure:"path"`
	Watchdog  HealthWatchdogConfig  `mapstructure:"watchdog"`
	Readiness HealthReadinessConfig `mapstructure:"readiness"`
}

// HealthWatchdogConfig configures active upstream socket monitoring.
type HealthWatchdogConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	Interval string `mapstructure:"interval"`
	// ExitAfter makes the process exit non-zero once the upstream has been
	// continuously unreachable for this long, so an orchestrator restarts it.
	// "0s" (the default) never exits.
	ExitAfter string `mapstructure:"exit_after"`
}

// HealthReadinessConfig configures the optional readiness endpoint. Unlike the
// watchdog (which dials the upstream socket — a liveness signal), readiness
// issues a real GET /containers/json against the upstream Docker API, so a
// daemon that accepts connections but no longer answers the API is reported
// unready. Disabled by default; the whole health.* block is reload-immutable.
type HealthReadinessConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	Path     string `mapstructure:"path"`
	Interval string `mapstructure:"interval"`
	Timeout  string `mapstructure:"timeout"`
}

// MetricsConfig configures the Prometheus metrics endpoint.
type MetricsConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Path    string `mapstructure:"path"`
}

// OTLPConfig configures the opt-in OTLP/HTTP JSON trace exporter. The whole
// otlp.* block is reload-immutable. Header values are secrets: every surface
// that renders config redacts them (keys are kept).
type OTLPConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// Endpoint is the full collector URL including the path, e.g.
	// https://collector:4318/v1/traces.
	Endpoint string `mapstructure:"endpoint"`
	// Headers are sent on every export request. Values are secrets.
	Headers map[string]string `mapstructure:"headers"`
	// Timeout bounds each export HTTP request (Go duration).
	Timeout string `mapstructure:"timeout"`
	// QueueSize bounds the in-memory span queue.
	QueueSize int64 `mapstructure:"queue_size"`
	// BatchSize is the maximum number of spans per export request.
	BatchSize int64 `mapstructure:"batch_size"`
	// FlushInterval is how long the worker waits to fill a batch (Go duration).
	FlushInterval string `mapstructure:"flush_interval"`
	// SampleRatio in [0,1] applies to new root traces only.
	SampleRatio float64 `mapstructure:"sample_ratio"`
	// ServiceName is the service.name resource attribute.
	ServiceName string        `mapstructure:"service_name"`
	TLS         OTLPTLSConfig `mapstructure:"tls"`
}

// ExecSessionsConfig configures the opt-in registry of exec sessions this
// proxy admitted. When enabled, POST /exec/{id}/start and /exec/{id}/resize
// (and the libpod spellings) are refused for an ID that was not created
// through this process under the same client profile, which makes the
// create-time Env and WorkingDir checks binding at start: Docker's exec
// inspect does not report either. The registry is in memory, so a restart, or a
// session created through another instance or straight against the daemon,
// leaves the ID unknown and refused. The whole exec_sessions.* block is
// reload-immutable.
type ExecSessionsConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// TTL is how long a session stays registered without a successful start or
	// resize (Go duration). Each admitted use renews it.
	TTL string `mapstructure:"ttl"`
	// MaxEntries bounds the registry; when full the least recently used
	// session is evicted.
	MaxEntries int `mapstructure:"max_entries"`
}

// OTLPTLSConfig is the client-side TLS configuration for the OTLP exporter.
type OTLPTLSConfig struct {
	// CAFile verifies the collector's certificate. Empty uses the system roots.
	CAFile             string `mapstructure:"ca_file"`
	InsecureSkipVerify bool   `mapstructure:"insecure_skip_verify"`
}

// ApprovalsConfig configures operator approval for requests that match a rule
// with action: hold. A held request waits for an operator decision made on the
// dedicated admin listener; an approval overrides only that hold rule's
// verdict, never a body inspector, ownership, visibility, mutation or rate
// limit. Every failure path denies.
//
// The block is decoded with a strict subtree decode (see checkApprovalsStrict
// in load.go): unknown keys are rejected and weak typing is off. The whole
// approvals.* block is reload-immutable. Hold rules themselves are ordinary
// policy and hot-reload.
type ApprovalsConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// Wait is how long a held request blocks for a decision before it answers
	// 403 approval_pending (Go duration, 0s to 55s; 0s never blocks).
	Wait string `mapstructure:"wait"`
	// AskTTL is the life of an undecided ask, and how long a denial sticks
	// (Go duration, 1m to 1h).
	AskTTL string `mapstructure:"ask_ttl"`
	// GrantTTL is the life of an approved, unused approval, counted from the
	// decision (Go duration, 30s to 1h).
	GrantTTL string `mapstructure:"grant_ttl"`
	// MaxPending bounds undecided asks per client profile (1 to 16).
	MaxPending int `mapstructure:"max_pending"`
	// MaxNewPerHour bounds new asks per client profile per hour (1 to 240).
	MaxNewPerHour int `mapstructure:"max_new_per_hour"`
	// MaxBodyBytes is the largest request body a held request may carry
	// (1024 to 1048576).
	MaxBodyBytes int64 `mapstructure:"max_body_bytes"`
	// Webhook, when its URL is set, posts a signed notification for each new
	// ask. It is notify only and never decides or delays a hold.
	Webhook ApprovalsWebhookConfig `mapstructure:"webhook"`
}

// ApprovalsWebhookConfig is the approvals.webhook block. Both fields are set
// together or both empty.
type ApprovalsWebhookConfig struct {
	// URL is the receiver: https, or http on a loopback address.
	URL string `mapstructure:"url"`
	// SecretFile holds the HMAC-SHA256 key (at least 32 bytes). It is read for
	// every post.
	SecretFile string `mapstructure:"secret_file"`
}

// AdminConfig configures the admin HTTP endpoints (POST <path> for
// candidate-config validation, POST <policy_diff_path> for a read-only
// comparison, GET <policy_version_path> for the active generation counter).
//
// By default the admin endpoints ride the main listener and therefore
// inherit its CIDR allowlist, mTLS, and rate-limit posture. When Listen is
// configured (Listen.Socket OR Listen.Address set), sockguard starts a
// dedicated http.Server on that address that serves ONLY the admin
// endpoints. The main Docker-API listener never sees admin traffic in that
// mode, and admin traffic never sees the Docker-API filter chain. Operators
// running production traffic alongside an automation/CI control plane
// should prefer the dedicated listener so the two surfaces are isolated
// at the OS/socket layer.
//
// Enabled is opt-in because a misconfigured admin path on a
// network-reachable listener would otherwise let any client submit YAML for
// parsing.
type AdminConfig struct {
	Enabled         bool   `mapstructure:"enabled"`
	Path            string `mapstructure:"path"`
	MaxRequestBytes int64  `mapstructure:"max_request_bytes"`
	// PolicyVersionPath is the GET endpoint that reports the active policy
	// generation counter and metadata (rules / profiles / compat-active /
	// content hash). It shares the admin layer with Path, so it inherits the
	// listener CIDR allowlist, mTLS, and rate-limit posture. Default
	// /admin/policy/version. Must differ from Path, health.path, and
	// metrics.path when those endpoints are enabled.
	PolicyVersionPath string `mapstructure:"policy_version_path"`
	// PolicyDiffPath shares the admin access boundary and body limit. Its
	// normalized path must not collide with another enabled endpoint.
	PolicyDiffPath string `mapstructure:"policy_diff_path"`
	// Listen optionally moves the admin endpoints to a dedicated listener
	// instead of sharing the main proxy listener. Configure either Socket
	// (unix) or Address (TCP, optionally wrapped in TLS). When unset, the
	// admin endpoints continue to ride the main listener.
	Listen AdminListenConfig `mapstructure:"listen"`
	// MountOn names the effective main listener (see Config.EffectiveListeners)
	// that carries in-band admin traffic when Listen is NOT configured. It
	// disambiguates "admin rides the main listener" once there is more than
	// one effective main listener — mounting admin on every listener by
	// default would silently widen the admin attack surface in proportion
	// to listener count. Required when Enabled && !Listen.Configured() &&
	// there are 2+ effective main listeners; ignored (may be left empty)
	// when there is exactly one, preserving today's zero-config behavior
	// byte-for-byte.
	MountOn string `mapstructure:"mount_on"`
}

// AdminListenConfig configures the dedicated admin listener. It embeds
// ListenConfig so operators have a single mental model for the two
// listeners; the behavioral differences are limited to defaults and
// the fact that the admin listener never carries Docker-API traffic.
//
// Configured reports whether a dedicated admin listener has been requested.
// When false the admin endpoints fall back to riding the main listener.
type AdminListenConfig struct {
	ListenConfig `mapstructure:",squash"`
	// InsecureAllowWideOpen is the third acknowledgment a wide-open admin
	// listener requires. The embedded insecure_allow_plain_tcp /
	// insecure_allow_unauthenticated_clients flags opt a non-loopback TCP
	// admin listener out of TLS, but unlike the main listener — where
	// unauthenticated requests still face the full policy filter chain — the
	// admin endpoints accept candidate YAML and expose policy metadata with
	// client CIDRs as their ONLY admission control. A non-loopback plaintext
	// admin listener with no clients.allowed_cidrs is therefore a validation
	// error unless this flag explicitly accepts that exposure.
	InsecureAllowWideOpen bool `mapstructure:"insecure_allow_wide_open"`
}

// Configured reports whether an admin listener address has been requested.
// It is the single source of truth used by both validation and serve wiring
// to decide whether to spin up the dedicated admin http.Server.
func (cfg AdminListenConfig) Configured() bool {
	return cfg.Socket != "" || cfg.Address != ""
}

// ReloadConfig configures the hot-reload pipeline.
//
// When Enabled, sockguard watches the config file via fsnotify and reloads
// on SIGHUP. A reload that mutates any immutable field — listen.*, server.*,
// upstream.socket, upstream.endpoints, upstream.failover, upstream.flavor,
// upstream.response_header_timeout,
// log.*, health.*, metrics.*, otlp.*, exec_sessions.*, admin.*, approvals.* — is rejected; the running config is
// preserved and the operator must restart sockguard to pick the new values up.
// (The endpoint set, failover policy, and flavor are pinned because the
// long-lived Resolver and engine-specific handler chain are built once at
// startup; upstream.request_timeout and upstream.hijack_inactivity_timeout stay
// mutable.)
//
// Debounce collapses bursts of filesystem events (editors commonly emit
// chmod + write + rename + create per save) into a single reload trigger.
// Default "250ms".
//
// Reload is opt-in because enabling it changes the meaning of SIGHUP:
// historically SIGHUP terminated sockguard; with reload enabled, SIGHUP
// triggers a config reload and never terminates the process. Operators
// that script around the old behavior must update their tooling before
// flipping this on.
type ReloadConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	Debounce string `mapstructure:"debounce"`
	// PollInterval is an optional fallback that periodically stats the
	// config file and triggers a reload when its size, modification time, or
	// inode has changed since the last check. Useful on filesystems where
	// fsnotify is unreliable (Synology / DSM btrfs bind-mounts, some FUSE
	// backends, NFS) — inotify events on the host don't always propagate
	// into the container, so a SIGHUP or this poll is the only way the
	// watcher learns the file moved. Empty string disables polling (default);
	// typical values are "5s"–"15s". SIGHUP remains the canonical reload
	// trigger for unreliable propagation backends.
	PollInterval string `mapstructure:"poll_interval"`
}

// PolicyBundleConfig configures verification of signed policy bundles.
//
// The out-of-band file selected by --policy-bundle-trust-config reuses this
// block for Enabled, trust roots, Rekor posture, and timeout. SignaturePath
// remains in the signed candidate YAML so an operator can rotate its bundle
// on reload. Copies of the pinned fields in the candidate are ignored: the
// file being authenticated cannot disable its own gate or redefine who is
// trusted to sign it.
type PolicyBundleConfig struct {
	Enabled               bool                     `mapstructure:"enabled"`
	SignaturePath         string                   `mapstructure:"signature_path"`
	AllowedSigningKeys    []PolicyBundleSigningKey `mapstructure:"allowed_signing_keys"`
	AllowedKeyless        []PolicyBundleKeyless    `mapstructure:"allowed_keyless"`
	RequireRekorInclusion bool                     `mapstructure:"require_rekor_inclusion"`
	VerifyTimeout         string                   `mapstructure:"verify_timeout"`
}

// PolicyBundleSigningKey is one entry in policy_bundle.allowed_signing_keys.
type PolicyBundleSigningKey struct {
	// PEM is the PEM-encoded public key (ECDSA, RSA, or ed25519).
	PEM string `mapstructure:"pem"`
}

// PolicyBundleKeyless is one entry in policy_bundle.allowed_keyless.
type PolicyBundleKeyless struct {
	// Issuer is the exact OIDC issuer URL to match against the Fulcio cert.
	Issuer string `mapstructure:"issuer"`
	// SubjectPattern is a Go regexp matched against the cert's SAN.
	SubjectPattern string `mapstructure:"subject_pattern"`
}

// MutationsConfig configures declarative fail-closed admission mutations
// (#151): a bounded set of config-driven rules that inject owner-independent
// labels or remap image references on a matched request body before the
// existing container_create/service body inspectors, image-trust
// verification, and ownership stamping run. See docs/content/docs for the
// full schema and security model.
//
// Mutations are deliberately not part of clients.profiles: v1 has one
// mutation authority and no global/profile merge rules — every configured
// rule applies identically regardless of which client profile matched the
// request. This block is decoded with a strict subtree decode (see
// decodeMutationsStrict in load.go) that rejects unknown keys and disables
// weak/YAML-typing coercion, unlike the rest of this legacy schema.
type MutationsConfig struct {
	Rules []MutationRuleConfig `mapstructure:"rules"`
}

// MutationRuleConfig is one declarative admission-mutation rule. Exactly one
// of InjectLabels/RemapImage/RemapBindSource/SetContainerFields must be set;
// validate.go enforces this and the remaining bounds (rule/label counts, key/value sizes, surface/action
// compatibility, overlap rejection, owner-label-key reservation).
type MutationRuleConfig struct {
	// ID uniquely identifies the rule for logging/audit correlation.
	// Required; must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.
	ID string `mapstructure:"id"`
	// Mode is the rule's rollout posture: "enforce" (default when empty),
	// "warn", or "audit". See config.ParseRolloutMode for semantics.
	Mode string `mapstructure:"mode"`
	// Surfaces lists the request surfaces this rule applies to, from
	// "container_create", "service_create", "service_update". No duplicates.
	Surfaces []string `mapstructure:"surfaces"`
	// InjectLabels configures a label-map merge mutation. Mutually exclusive
	// with RemapImage.
	InjectLabels *InjectLabelsMutationConfig `mapstructure:"inject_labels"`
	// RemapImage configures a single string-field image replace mutation.
	// Mutually exclusive with InjectLabels.
	RemapImage *ImageRemapMutationConfig `mapstructure:"remap_image"`
	// RemapBindSource configures a host-path prefix rewrite of bind-mount
	// sources, for Docker-out-of-Docker runners. Mutually exclusive with
	// InjectLabels and RemapImage.
	RemapBindSource *BindSourceRemapMutationConfig `mapstructure:"remap_bind_source"`
	// SetContainerFields overwrites container create settings. Mutually
	// exclusive with InjectLabels, RemapImage and RemapBindSource.
	SetContainerFields *ContainerFieldsMutationConfig `mapstructure:"set_container_fields"`
}

// ContainerFieldsMutationConfig overwrites the listed settings on container
// create, whatever the client sent. An unset key is left as the client sent
// it, and at least one must be set. Valid on the container_create and
// libpod_container_create surfaces. On libpod the values are written to the
// matching SpecGenerator fields, and one that has no libpod form is refused at
// load.
type ContainerFieldsMutationConfig struct {
	// User replaces the top-level User.
	User *string `mapstructure:"user"`
	// NetworkMode replaces HostConfig.NetworkMode and drops every
	// NetworkingConfig.EndpointsConfig entry with another name.
	NetworkMode *string `mapstructure:"network_mode"`
	// SecurityOpt replaces HostConfig.SecurityOpt. An empty list clears it,
	// which is different from leaving it unset.
	SecurityOpt []string `mapstructure:"security_opt"`
	// RestartPolicy replaces HostConfig.RestartPolicy.
	RestartPolicy *ContainerRestartPolicyMutationConfig `mapstructure:"restart_policy"`
	// LogConfig replaces HostConfig.LogConfig.
	LogConfig *ContainerLogMutationConfig `mapstructure:"log_config"`
	// CgroupParent replaces HostConfig.CgroupParent.
	CgroupParent *string `mapstructure:"cgroup_parent"`
}

// ContainerRestartPolicyMutationConfig is a whole restart policy. Name is
// "no", "always", "unless-stopped" or "on-failure"; MaximumRetryCount goes
// with "on-failure" only.
type ContainerRestartPolicyMutationConfig struct {
	Name              string `mapstructure:"name"`
	MaximumRetryCount int    `mapstructure:"maximum_retry_count"`
}

// ContainerLogMutationConfig is a whole log configuration. Option names in
// Config keep the letter case written.
type ContainerLogMutationConfig struct {
	Type   string            `mapstructure:"type"`
	Config map[string]string `mapstructure:"config"`
}

// BindSourceRemapMutationConfig rewrites a bind-mount source from the path a
// Docker-out-of-Docker client sees (From) to the path the daemon's host sees
// (To). Both must be absolute, already-clean paths with no ":", ",", control
// characters or NUL. A source matches only on a path-component boundary
// (From "/builds" matches "/builds" and "/builds/x", never "/builds2"), and
// a ".." component in a matching source is refused. Valid on the
// container_create and libpod_container_create surfaces.
type BindSourceRemapMutationConfig struct {
	From string `mapstructure:"from"`
	To   string `mapstructure:"to"`
}

// InjectLabelsMutationConfig unconditionally sets/replaces the configured
// labels on every request matching the rule's surfaces. Valid only on
// surfaces that carry a label map (container_create, service_create).
type InjectLabelsMutationConfig struct {
	Labels map[string]string `mapstructure:"labels"`
}

// ImageRemapMutationConfig rewrites a matched image reference. Match is
// "exact" (the whole reference must equal From) or "prefix" (From must
// prefix the reference; the remainder is preserved after To).
type ImageRemapMutationConfig struct {
	Match string `mapstructure:"match"`
	From  string `mapstructure:"from"`
	To    string `mapstructure:"to"`
}

// RuleConfig represents a single access control rule in config.
type RuleConfig struct {
	Match  MatchConfig `mapstructure:"match"`
	Action string      `mapstructure:"action"`
	Reason string      `mapstructure:"reason"`
	// OverLimit optionally asks an operator about a container create that the
	// request_body limits refuse and these wider values pass. It needs
	// approvals.enabled and is only supported on an allow or hold rule for
	// POST /containers/create or POST /libpod/containers/create.
	OverLimit *OverLimitConfig `mapstructure:"over_limit"`
}

// OverLimitConfig is the wider values a rule's over_limit block asks an
// operator about. Lists add to the request_body list and numbers replace its
// ceiling.
type OverLimitConfig struct {
	// AllowedCapabilities adds Linux capabilities to allowed_capabilities.
	AllowedCapabilities []string `mapstructure:"allowed_capabilities"`
	// AllowedImages adds image references to a non-empty allowed_images.
	AllowedImages []string `mapstructure:"allowed_images"`
	// MaxMemoryBytes replaces max_memory_bytes and must be above it.
	MaxMemoryBytes *int64 `mapstructure:"max_memory_bytes"`
	// MaxMemorySwapBytes replaces max_memory_swap_bytes and must be above it.
	MaxMemorySwapBytes *int64 `mapstructure:"max_memory_swap_bytes"`
	// MaxPids replaces max_pids and must be above it.
	MaxPids *int64 `mapstructure:"max_pids"`
	// MaxNanoCPUs replaces max_nano_cpus and must be above it.
	MaxNanoCPUs *int64 `mapstructure:"max_nano_cpus"`
}

// MatchConfig represents the match criteria for a rule.
type MatchConfig struct {
	Method string `mapstructure:"method"`
	Path   string `mapstructure:"path"`
	// Query optionally constrains the request query string. The rule matches
	// only when every listed key is present and every occurrence of it equals
	// one of its patterns (exact text, or "*" for any run of characters).
	// Keys not listed are unconstrained unless query_keys is set. A query that
	// does not parse never satisfies an allow rule and always satisfies a deny
	// rule.
	Query map[string][]string `mapstructure:"query"`
	// QueryKeys optionally closes the request query on an allow rule: the rule
	// matches only when every parameter name in the query is listed here or is
	// a key of query. It does not require any of them to be present. Names are
	// literal, compared exactly after URL decoding. Unset (or null) leaves
	// unlisted parameters alone, while an empty list allows none beyond the
	// keys of query. Deny and hold rules refuse it.
	QueryKeys []string `mapstructure:"query_keys"`
	// Body optionally constrains the request body. The rule matches only when
	// the body is a JSON object whose named top-level fields each carry a value
	// matching one of their patterns (exact text, or "*" for any run of
	// characters). Fields not listed are unconstrained. A body that is not a
	// JSON object, or is larger than 1 MiB, never satisfies an allow rule and
	// always satisfies a deny rule.
	Body map[string][]string `mapstructure:"body"`
}

// FileNotFound reports that the load found no file at its path, so this config
// is the built-in defaults plus any environment overrides.
func (c *Config) FileNotFound() bool { return c != nil && c.fileNotFound }

// Defaults returns a Config with sensible defaults.
//
// The default listener is loopback TCP 127.0.0.1:2375 so local development
// stays simple without exposing the Docker API proxy on the network. To expose
// Sockguard on non-loopback TCP you must either configure listen.tls for mTLS
// or explicitly opt into legacy plaintext mode with both
// listen.insecure_allow_plain_tcp=true and
// listen.insecure_allow_unauthenticated_clients=true.
func Defaults() Config {
	return Config{
		Listen: ListenConfig{
			Address:    "127.0.0.1:2375",
			SocketMode: HardenedListenSocketMode, // used only when the user opts into a unix socket listener
		},
		Server: ServerConfig{
			// 30s matches serve.go's pre-existing hardcoded shutdown grace
			// period; see ShutdownGrace's doc comment.
			ShutdownGrace: "30s",
		},
		Upstream: UpstreamConfig{
			Socket: "/var/run/docker.sock",
			// 60s bounds a hung upstream body or heavy read by default; set
			// "off" (or the legacy "") to disable. See RequestTimeout's doc
			// comment for the full migration story.
			RequestTimeout: "60s",
			// 30s matches the transport value that was hard-coded before
			// response_header_timeout existed; see its doc comment.
			ResponseHeaderTimeout: "30s",
			// 10m matches hijack.go's pre-existing hardcoded default; see
			// HijackInactivityTimeout's doc comment.
			HijackInactivityTimeout: "10m",
			// "auto" probes GET /version once at startup. See Flavor's doc
			// comment for why the default is a probe rather than "docker".
			Flavor: string(upstreamflavor.Auto),
		},
		Log: LogConfig{
			Level:     "info",
			Format:    "json",
			Output:    "stderr",
			AccessLog: true,
			Audit: AuditLogConfig{
				Enabled: false,
				Format:  "json",
				Output:  "stderr",
			},
		},
		Response: ResponseConfig{
			// Default to minimal deny responses: the generic message only,
			// no method, path, or reason echoed back. Verbose mode is still
			// supported for rule-authoring and dev work, but it is never a
			// production default because it can leak request path details
			// (even with `/secrets/*` and `/swarm/unlockkey` redacted) that
			// a honest security product should not hand a denied caller.
			DenyVerbosity:         "minimal",
			MaxBufferedBody:       DefaultMaxBufferedBody,
			RedactContainerEnv:    true,
			RedactMountPaths:      true,
			RedactNetworkTopology: true,
			RedactSensitiveData:   true,
		},
		RequestBody: RequestBodyConfig{
			// Image trust defaults to requiring a Rekor inclusion proof for
			// keyless signatures (matching policy_bundle), so old/revoked
			// signatures cannot be replayed without a transparency-log entry.
			// Operators must opt out explicitly.
			ContainerCreate: ContainerCreateRequestBodyConfig{
				ImageTrust:    ImageTrustConfig{RequireRekorInclusion: true},
				UnknownFields: UnknownFieldsAllow,
				// Default allow keeps today's Docker-compat StorageOpt traffic
				// working; see AllowStorageOpts.
				AllowStorageOpts: new(true),
			},
			LibpodContainerCreate: LibpodContainerCreateRequestBodyConfig{
				ImageTrust:    ImageTrustConfig{RequireRekorInclusion: true},
				UnknownFields: UnknownFieldsAllow,
			},
			ImagePull: ImagePullRequestBodyConfig{
				AllowOfficial: true,
			},
			ImageLoad: ImageLoadRequestBodyConfig{
				AllowOfficial: true,
			},
			Service: ServiceRequestBodyConfig{
				AllowOfficial: true,
				ImageTrust:    ImageTrustConfig{RequireRekorInclusion: true},
			},
			Plugin: PluginRequestBodyConfig{
				AllowOfficial: true,
			},
			// Network.EndpointConfig.AllowAliases defaults true so the granular
			// form's default reproduces allow_endpoint_config's long-standing
			// unconditional-allow behavior for Aliases exactly (#186) — see
			// EndpointConfigRequestBodyConfig's doc comment. LibpodNetwork
			// reuses the same struct type and gets the identical default
			// because it gates the same thing on the other API family:
			// POST /libpod/networks/{name}/connect carries Podman's own
			// `aliases` field, which filter.libpodNetworkConnectRequest
			// projects onto Docker's Aliases for the shared gate.
			Network: NetworkRequestBodyConfig{
				EndpointConfig: EndpointConfigRequestBodyConfig{
					AllowAliases: true,
				},
			},
			LibpodNetwork: NetworkRequestBodyConfig{
				EndpointConfig: EndpointConfigRequestBodyConfig{
					AllowAliases: true,
				},
			},
		},
		Clients: ClientsConfig{
			ContainerLabels: ClientContainerLabelsConfig{
				LabelPrefix: "com.sockguard.allow.",
			},
		},
		Ownership: OwnershipConfig{
			LabelKey:           "com.sockguard.owner",
			AllowUnownedImages: true,
		},
		Health: HealthConfig{
			Enabled: true,
			Path:    "/health",
			Watchdog: HealthWatchdogConfig{
				Enabled:   false,
				Interval:  "5s",
				ExitAfter: "0s",
			},
			Readiness: HealthReadinessConfig{
				Enabled:  false,
				Path:     "/ready",
				Interval: "10s",
				Timeout:  "5s",
			},
		},
		Metrics: MetricsConfig{
			Enabled: false,
			Path:    "/metrics",
		},
		OTLP: OTLPConfig{
			Enabled:       false,
			Headers:       map[string]string{},
			Timeout:       "5s",
			QueueSize:     2048,
			BatchSize:     256,
			FlushInterval: "2s",
			SampleRatio:   1.0,
			ServiceName:   "sockguard",
		},
		ExecSessions: ExecSessionsConfig{
			Enabled:    false,
			TTL:        "1h",
			MaxEntries: 4096,
		},
		Approvals: ApprovalsConfig{
			Enabled:       false,
			Wait:          "30s",
			AskTTL:        "10m",
			GrantTTL:      "5m",
			MaxPending:    4,
			MaxNewPerHour: 20,
			MaxBodyBytes:  65536,
		},
		Admin: AdminConfig{
			Enabled:           false,
			Path:              "/admin/validate",
			MaxRequestBytes:   524288,
			PolicyVersionPath: "/admin/policy/version",
			PolicyDiffPath:    "/admin/policy/diff",
			Listen: AdminListenConfig{
				ListenConfig: ListenConfig{
					// Socket and Address both default to "" so the admin endpoints
					// ride the main listener until the operator opts in. SocketMode
					// still defaults to the hardened mode so that an operator who
					// only sets admin.listen.socket gets owner-only permissions
					// without needing to repeat the boilerplate.
					SocketMode: HardenedListenSocketMode,
				},
			},
		},
		Reload: ReloadConfig{
			Enabled:      false,
			Debounce:     "250ms",
			PollInterval: "",
		},
		PolicyBundle: PolicyBundleConfig{
			Enabled:               false,
			RequireRekorInclusion: true,
		},
		Rules: []RuleConfig{
			{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"},
			{Match: MatchConfig{Method: "HEAD", Path: "/_ping"}, Action: "allow"},
			{Match: MatchConfig{Method: "GET", Path: "/version"}, Action: "allow"},
			{Match: MatchConfig{Method: "GET", Path: "/events"}, Action: "allow"},
			{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny", Reason: "no matching allow rule"},
		},
		InsecureAllowReadExfiltration: false,
	}
}
