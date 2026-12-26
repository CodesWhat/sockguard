package clientacl

import (
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/certmatch"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerclient"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/pkipin"
)

const DefaultLabelPrefix = "com.sockguard.allow."

const (
	reasonCodeClientACLMisconfigured            = "client_acl_misconfigured"
	reasonCodeClientIPNotAllowed                = "client_ip_not_allowed"
	reasonCodeClientIdentityLookupFailed        = "client_identity_lookup_failed"
	reasonCodeClientLabelACLLookupFailed        = "client_label_acl_lookup_failed"
	reasonCodeClientLabelACLEvalFailed          = "client_label_acl_evaluation_failed"
	reasonCodeClientLabelACLLinkLocalUnresolved = "client_label_acl_link_local_unresolved"
	reasonCodeClientLabelPolicyDenied           = "client_label_policy_denied_request"
)

// Options configures client admission and per-client container-label ACLs.
type Options struct {
	AllowedCIDRs    []string
	ContainerLabels ContainerLabelOptions
	Profiles        ProfileOptions
	// ProfileModes maps a profile name to its rollout mode (enforce / warn /
	// audit). Profiles absent from the map are treated as enforce. Set by
	// the serve wiring from cfg.Clients.Profiles[*].Mode.
	ProfileModes map[string]string
	// HeaderCredentials configures profile selection from the
	// X-Sockguard-Credential header. Zero value: feature off.
	HeaderCredentials HeaderCredentialOptions
	// Stage selects which half of client ACL the middleware runs. The zero
	// value runs both in one layer.
	Stage Stage
}

// Stage names a half of client ACL. Identity selection (allowed CIDRs and
// profile selectors) reads only the connection and never leaves the process.
// Label evaluation resolves the caller's container through the Docker daemon.
// Splitting them lets a deployment place its rate and concurrency limits
// between the two, so a client that has exhausted its quota is refused before
// it can cause another daemon lookup.
type Stage int

const (
	// StageAll runs identity selection and then label evaluation.
	StageAll Stage = iota
	// StageIdentity runs allowed-CIDR admission and profile selection only.
	StageIdentity
	// StageLabels runs container-label evaluation only. It expects an
	// identity stage to have stamped the request's profile and rollout mode.
	StageLabels
)

// ContainerLabelOptions configures opt-in ACLs loaded from the caller
// container's labels after resolving the client by source IP.
type ContainerLabelOptions struct {
	Enabled     bool
	LabelPrefix string
}

// ProfileOptions configures named profile selection for callers.
type ProfileOptions struct {
	DefaultProfile     string
	SourceIPs          []SourceIPProfileAssignment
	ClientCertificates []ClientCertificateProfileAssignment
	UnixPeers          []UnixPeerProfileAssignment
}

// SourceIPProfileAssignment maps one or more source CIDRs to a named profile.
type SourceIPProfileAssignment struct {
	Profile string
	CIDRs   []string
}

// ClientCertificateProfileAssignment maps one or more client-certificate common
// names to a named profile.
type ClientCertificateProfileAssignment struct {
	Profile             string
	CommonNames         []string
	DNSNames            []string
	IPAddresses         []string
	URISANs             []string
	SPIFFEIDs           []string
	PublicKeySHA256Pins []string
}

// UnixPeerProfileAssignment maps unix peer credentials to a named profile.
type UnixPeerProfileAssignment struct {
	Profile string
	UIDs    []uint32
	GIDs    []uint32
	PIDs    []int32
}

type resolvedClient struct {
	ID     string
	Name   string
	Labels map[string]string
	// labelACLRules holds the *filter.CompiledRule values derived from
	// Labels using the middleware's configured labelPrefix. They are
	// populated by the clientCache so that repeated requests from the same
	// IP within the cache TTL skip the per-request re-sort + re-compile
	// cost. A nil slice (with hasLabelACLRules=false) means the cache
	// hasn't precompiled — callers fall back to compileContainerLabelRules.
	labelACLRules    []*filter.CompiledRule
	hasLabelACLRules bool
	labelACLErr      error
}

type compiledOptions struct {
	allowedCIDRs           []netip.Prefix
	labelPrefix            string
	labelsOn               bool
	defaultProfile         string
	sourceIPProfiles       []compiledSourceIPProfileAssignment
	sourceIPProfileIndex   *sourceIPProfileIndex
	clientCertProfiles     []compiledClientCertificateProfileAssignment
	clientCertProfileIndex *clientCertificateProfileIndex
	unixPeerProfiles       []compiledUnixPeerProfileAssignment
	headerCredentials      *compiledHeaderCredentials
	profileModes           map[string]string
}

type profileMatchStrategy string

const (
	profileMatchStrategyClientCertificate profileMatchStrategy = "client_certificate"
	profileMatchStrategyUnixPeer          profileMatchStrategy = "unix_peer"
	profileMatchStrategySourceIP          profileMatchStrategy = "source_ip"
	profileMatchStrategyDefaultProfile    profileMatchStrategy = "default_profile"
	profileMatchStrategyHeaderCredential  profileMatchStrategy = "header_credential" // #nosec G101 -- public profile selection label.
)

type profileLookupResult struct {
	profile string
	ok      bool
}

// profileIndexMaxSize is the per-process upper bound on each profile lookup
// index (source IP and client certificate). Entries beyond this cap are
// evicted LRU. 1024 covers all realistic deployments without unbounded growth.
const profileIndexMaxSize = 1024

// These per-process runtime indexes avoid re-scanning the configured profile
// assignments on every request for the same concrete client IP or certificate.
// Selection semantics stay the same: the first lookup for a key still walks the
// assignment list in config order, then memoizes that first-match-wins result.
// Both indexes are bounded LRUs so they never grow without limit.
// profileLRU is a bounded LRU cache of profile lookups keyed by an arbitrary
// comparable key. Both the source-IP and client-cert indexes parameterize it
// so they share one implementation of lookup/store and the eviction policy.
type profileLRU[K comparable] struct {
	mu      sync.Mutex
	entries map[K]*list.Element
	order   *list.List
}

type profileLRUNode[K comparable] struct {
	key    K
	result profileLookupResult
}

type sourceIPProfileIndex = profileLRU[netip.Addr]

type clientCertificateProfileIndex = profileLRU[[sha256.Size]byte]

type compiledSourceIPProfileAssignment struct {
	profile string
	cidrs   []netip.Prefix
}

type compiledClientCertificateProfileAssignment struct {
	profile             string
	commonNames         []string
	dnsNames            []string
	ipAddresses         []netip.Addr
	uriSANs             []string
	spiffeIDs           []string
	publicKeySHA256Pins []string
}

type compiledUnixPeerProfileAssignment struct {
	profile string
	uids    []uint32
	gids    []uint32
	pids    []int32
}

func (c compiledOptions) hasProfileSelection() bool {
	return c.defaultProfile != "" || len(c.sourceIPProfiles) > 0 || len(c.clientCertProfiles) > 0 || len(c.unixPeerProfiles) > 0 || c.headerCredentials != nil
}

type listedContainer struct {
	ID              string            `json:"Id"`
	Names           []string          `json:"Names"`
	Labels          map[string]string `json:"Labels"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress         string `json:"IPAddress"`
			GlobalIPv6Address string `json:"GlobalIPv6Address"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// inspectedContainer is the subset of GET /containers/{id}/json needed to
// confirm that a container still holds a given address. It is deliberately a
// different shape from listedContainer: /containers/json returns the summary
// form, which carries only NetworkSettings.Networks, while the inspect
// response also flattens the default network's endpoint onto NetworkSettings
// itself (the legacy DefaultNetworkSettings fields, emitted by every daemon
// that predates their removal). A container started with a plain `docker run`
// on the default bridge is reported in both places, so reading only Networks
// would still work there — but reading only the top-level fields would miss
// every user-defined network. Both are read so neither shape produces a false
// negative.
type inspectedContainer struct {
	NetworkSettings struct {
		IPAddress         string `json:"IPAddress"`
		GlobalIPv6Address string `json:"GlobalIPv6Address"`
		Networks          map[string]struct {
			IPAddress         string `json:"IPAddress"`
			GlobalIPv6Address string `json:"GlobalIPv6Address"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

type upstreamResolver struct {
	client *http.Client
}

type contextKey int

const (
	contextKeyProfile contextKey = iota
	contextKeyConnectionIdentity
	contextKeyCredentialID
)

type connectionIdentity struct {
	unixPeer    *unixPeerCredentials
	unixPeerErr error
}

// Middleware applies client CIDR admission checks and optional per-client
// label ACLs resolved from the caller container's source IP.
func Middleware(upstreamSocket string, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	client := dockerclient.New(upstreamSocket)
	return middlewareWithImageInspector(logger, opts, newACLResolveClientForClient(client, resolvedLabelPrefix(opts)), upstreamResolver{client: client}.imageLabels)
}

// MiddlewareWithRoundTripper is Middleware over the shared upstream RoundTripper
// (typically an *upstream.Resolver) so container-label ACL resolution follows
// the same active endpoint as the proxied request under failover.
func MiddlewareWithRoundTripper(rt http.RoundTripper, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	if opts.Stage == StageIdentity {
		// Identity selection never resolves a container, so it needs neither a
		// daemon client nor a lookup cache.
		return middlewareWithDeps(logger, opts, nil)
	}
	client := dockerclient.NewWithRoundTripper(rt)
	return middlewareWithImageInspector(logger, opts, newACLResolveClientForClient(client, resolvedLabelPrefix(opts)), upstreamResolver{client: client}.imageLabels)
}

// resolvedLabelPrefix replicates the label-prefix resolution from
// compileOptions so newACLResolveClient can pre-bind a compile hook on the
// cache without standing up the full compiled options pipeline first.
func resolvedLabelPrefix(opts Options) string {
	if !opts.ContainerLabels.Enabled {
		return ""
	}
	if prefix := opts.ContainerLabels.LabelPrefix; prefix != "" {
		return prefix
	}
	return DefaultLabelPrefix
}

func middlewareWithDeps(logger *slog.Logger, opts Options, resolveClient func(context.Context, netip.Addr) (resolvedClient, bool, error)) func(http.Handler) http.Handler {
	return middlewareWithImageInspector(logger, opts, resolveClient, nil)
}

// middlewareWithImageInspector is middlewareWithDeps plus the upstream image
// inspect the delegation check needs. A nil inspector makes a container create
// from a label-restricted caller fail closed.
func middlewareWithImageInspector(logger *slog.Logger, opts Options, resolveClient func(context.Context, netip.Addr) (resolvedClient, bool, error), inspectImage imageLabelInspector) func(http.Handler) http.Handler {
	compiled, err := compileOptions(opts)
	if err != nil {
		logger.Error("invalid client ACL config", "error", err)
		return func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				logging.SetDeniedWithCode(w, r, reasonCodeClientACLMisconfigured, "client ACL misconfigured", filter.NormalizePath)
				_ = httpjson.Write(w, http.StatusInternalServerError, httpjson.ErrorResponse{Message: "client ACL misconfigured", ReasonCode: logging.ReasonCodeForRequest(w, r)})
			})
		}
	}

	runIdentity := opts.Stage != StageLabels
	runLabels := opts.Stage != StageIdentity && compiled.labelsOn
	identityNeeded := runIdentity && (len(compiled.allowedCIDRs) > 0 || compiled.hasProfileSelection())
	if !identityNeeded && !runLabels {
		return func(next http.Handler) http.Handler { return next }
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP, ipOK := remoteIP(r.RemoteAddr)
			if runIdentity {
				if !enforceAllowedCIDRs(compiled, clientIP, ipOK, w, r) {
					return
				}

				var ok bool
				r, ok = applyProfileSelection(compiled, logger, w, r, clientIP, ipOK)
				if !ok {
					return
				}
			}

			if !runLabels || !ipOK {
				next.ServeHTTP(w, r)
				return
			}

			evaluateLabelACL(labelACLRequest{
				compiled:      compiled,
				logger:        logger,
				resolveClient: resolveClient,
				next:          next,
				w:             w,
				r:             r,
				clientIP:      clientIP,
				inspectImage:  inspectImage,
			})
		})
	}
}

// enforceAllowedCIDRs returns false (after writing a 403) when allowedCIDRs
// is set and the client either has no resolvable IP or is not in the list.
// Returns true when the CIDR gate is off or the client passes.
func enforceAllowedCIDRs(compiled compiledOptions, clientIP netip.Addr, ipOK bool, w http.ResponseWriter, r *http.Request) bool {
	if len(compiled.allowedCIDRs) == 0 {
		return true
	}
	if !ipOK || !ipAllowed(clientIP, compiled.allowedCIDRs) {
		logging.SetDeniedWithCode(w, r, reasonCodeClientIPNotAllowed, "client IP not allowed", filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: "client IP not allowed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return false
	}
	return true
}

// applyProfileSelection resolves the client to a profile (when any selectors
// are configured) and stamps the profile + rollout mode onto the request
// meta. Returns the (possibly-rewrapped) *http.Request plus ok=false after
// writing a denial when identity lookup fails.
func applyProfileSelection(compiled compiledOptions, logger *slog.Logger, w http.ResponseWriter, r *http.Request, clientIP netip.Addr, ipOK bool) (*http.Request, bool) {
	// A header credential outranks every other selector, and a presented one is
	// never ignored: it selects its profile or the request is denied. Nothing
	// below runs for it, so a bad credential cannot be rescued by a certificate,
	// a unix peer, a source IP or the default profile.
	if compiled.headerCredentials != nil {
		req, handled, ok := applyHeaderCredential(compiled, logger, w, r)
		if handled {
			return req, ok
		}
	}
	profile, strategy, ok, err := selectProfile(r, clientIP, ipOK, compiled)
	if err != nil {
		logger.ErrorContext(r.Context(), "client identity lookup failed", "error", err)
		logging.SetDeniedWithCode(w, r, reasonCodeClientIdentityLookupFailed, "client identity lookup failed", filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "client identity lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return r, false
	}
	if !ok {
		return r, true
	}
	logger.DebugContext(r.Context(), "client ACL profile matched", "profile", profile, "strategy", strategy)
	if meta := logging.MetaForRequest(w, r); meta != nil {
		meta.Profile = profile
		meta.RolloutMode = compiled.profileModes[profile]
	}
	logging.SelectDenyBodyProfile(r, profile)
	return r.WithContext(withProfile(r.Context(), profile)), true
}

// labelACLRequest bundles the parameters evaluateLabelACL needs to resolve
// and enforce a client's container-label ACL for a single request.
type labelACLRequest struct {
	compiled      compiledOptions
	logger        *slog.Logger
	resolveClient func(context.Context, netip.Addr) (resolvedClient, bool, error)
	next          http.Handler
	w             http.ResponseWriter
	r             *http.Request
	clientIP      netip.Addr
	inspectImage  imageLabelInspector
}

// evaluateLabelACL resolves the client's container labels (when enabled),
// compiles ACL rules from those labels, and runs the request through them.
// On allow / no-match the request flows to next; on deny we either pass
// through with would-deny metadata (audit/dry-run) or emit a 403.
//
// IP→label resolution is inherently race-prone: container teardown followed
// by IP recycling creates a window where labels from a new container may
// be applied to a request from the old one. Operators that need strong
// isolation should prefer UID/GID unix-peer profile assignment instead.
func evaluateLabelACL(req labelACLRequest) {
	compiled, logger, resolveClient, next, w, r, clientIP := req.compiled, req.logger, req.resolveClient, req.next, req.w, req.r, req.clientIP

	client, found, err := resolveClient(r.Context(), clientIP)
	if err != nil {
		logger.ErrorContext(r.Context(), "client label ACL lookup failed", "error", err, "client_ip", clientIP.String())
		logging.SetDeniedWithCode(w, r, reasonCodeClientLabelACLLookupFailed, "client label ACL lookup failed", filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "client label ACL lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}
	if !found {
		// An IPv6 link-local source is an on-link peer, which is exactly the
		// population label ACLs identify, but containerHasIP only knows the
		// IPv4 and global IPv6 addresses the daemon reports. Unknown there
		// must not mean unrestricted.
		if clientIP.Is6() && clientIP.IsLinkLocalUnicast() {
			const message = "client label policy denied request: IPv6 link-local caller could not be resolved to a container"
			if logging.MetaForRequest(w, r).AllowsPassThrough() {
				logging.SetWouldDenyWithCode(w, r, reasonCodeClientLabelACLLinkLocalUnresolved, message, filter.NormalizePath)
				next.ServeHTTP(w, r)
				return
			}
			logging.SetDeniedWithCode(w, r, reasonCodeClientLabelACLLinkLocalUnresolved, message, filter.NormalizePath)
			_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
			return
		}
		next.ServeHTTP(w, r)
		return
	}

	rules, hasACLLabels, err := resolveLabelACLRules(client, compiled.labelPrefix)
	if err != nil {
		logger.ErrorContext(r.Context(), "client label ACL evaluation failed",
			"error", err,
			"client_ip", clientIP.String(),
			"client_container", clientName(client),
		)
		logging.SetDeniedWithCode(w, r, reasonCodeClientLabelACLEvalFailed, "client label ACL evaluation failed", filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "client label ACL evaluation failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}
	if !hasACLLabels {
		next.ServeHTTP(w, r)
		return
	}

	action, _, _ := filter.Evaluate(rules, r)
	if action == filter.ActionAllow {
		// The request is inside the caller's own grants. A create or update
		// that carries ACL labels must not widen them for the new workload.
		message, inspectErr := delegationDenial(w, r, client, compiled.labelPrefix, req.inspectImage)
		if message == "" {
			next.ServeHTTP(w, r)
			return
		}
		if inspectErr != nil {
			logger.WarnContext(r.Context(), "client label ACL delegation check could not inspect the request body",
				"error", inspectErr, "client_ip", clientIP.String(), "client_container", clientName(client))
		}
		if logging.MetaForRequest(w, r).AllowsPassThrough() {
			logging.SetWouldDenyWithCode(w, r, reasonCodeClientLabelACLDelegationDenied, message, filter.NormalizePath)
			next.ServeHTTP(w, r)
			return
		}
		logging.SetDeniedWithCode(w, r, reasonCodeClientLabelACLDelegationDenied, message, filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}

	if logging.MetaForRequest(w, r).AllowsPassThrough() {
		logging.SetWouldDenyWithCode(w, r, reasonCodeClientLabelPolicyDenied, "client label policy denied request", filter.NormalizePath)
		next.ServeHTTP(w, r)
		return
	}
	logging.SetDeniedWithCode(w, r, reasonCodeClientLabelPolicyDenied, "client label policy denied request", filter.NormalizePath)
	_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: "client label policy denied request", ReasonCode: logging.ReasonCodeForRequest(w, r)})
}

// resolveLabelACLRules prefers cache-precompiled rules when the resolver
// pre-populated them. hasLabelACLRules=false alongside a non-nil labelACLErr
// still counts as precomputed — the error must be surfaced, not silently
// retried (otherwise a transient compile failure would fail open on the
// next request that hits the same client).
func resolveLabelACLRules(client resolvedClient, labelPrefix string) ([]*filter.CompiledRule, bool, error) {
	if client.hasLabelACLRules || client.labelACLErr != nil {
		return client.labelACLRules, client.hasLabelACLRules, client.labelACLErr
	}
	return compileContainerLabelRules(client.Labels, labelPrefix)
}

func newACLResolveClientForClient(client *http.Client, labelPrefix string) func(context.Context, netip.Addr) (resolvedClient, bool, error) {
	resolver := upstreamResolver{
		client: client,
	}
	cache := newClientCache(clientCacheTTL, clientCacheMaxSize, time.Now, resolver.resolveClient)
	cache.verifyLive = resolver.containerOwnsAddr
	if labelPrefix != "" {
		cache.augment = func(c resolvedClient) resolvedClient {
			return withCompiledLabelRules(c, labelPrefix)
		}
	}
	return cache.Lookup
}

// withCompiledLabelRules pre-compiles a resolved client's label ACL rules
// using the given prefix and returns the augmented client. The clientCache
// caches the result so a busy client doesn't pay for re-compilation on
// every request within the cache TTL.
func withCompiledLabelRules(client resolvedClient, labelPrefix string) resolvedClient {
	if labelPrefix == "" || len(client.Labels) == 0 {
		return client
	}
	rules, hasACLLabels, err := compileContainerLabelRules(client.Labels, labelPrefix)
	client.labelACLRules = rules
	client.hasLabelACLRules = hasACLLabels
	client.labelACLErr = err
	return client
}

func compileOptions(opts Options) (compiledOptions, error) {
	compiled := compiledOptions{
		labelPrefix:    opts.ContainerLabels.LabelPrefix,
		labelsOn:       opts.ContainerLabels.Enabled,
		defaultProfile: strings.TrimSpace(opts.Profiles.DefaultProfile),
		profileModes:   opts.ProfileModes,
	}
	headerCredentials, err := compileHeaderCredentials(opts.HeaderCredentials)
	if err != nil {
		return compiled, err
	}
	compiled.headerCredentials = headerCredentials
	if compiled.labelsOn && compiled.labelPrefix == "" {
		compiled.labelPrefix = DefaultLabelPrefix
	}

	compiled.allowedCIDRs = make([]netip.Prefix, 0, len(opts.AllowedCIDRs))
	for _, raw := range opts.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return compiled, fmt.Errorf("parse allowed CIDR %q: %w", raw, err)
		}
		compiled.allowedCIDRs = append(compiled.allowedCIDRs, prefix.Masked())
	}

	compiled.sourceIPProfiles = make([]compiledSourceIPProfileAssignment, 0, len(opts.Profiles.SourceIPs))
	for _, assignment := range opts.Profiles.SourceIPs {
		compiledAssignment := compiledSourceIPProfileAssignment{
			profile: strings.TrimSpace(assignment.Profile),
			cidrs:   make([]netip.Prefix, 0, len(assignment.CIDRs)),
		}
		for _, raw := range assignment.CIDRs {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return compiled, fmt.Errorf("parse profile CIDR %q: %w", raw, err)
			}
			compiledAssignment.cidrs = append(compiledAssignment.cidrs, prefix.Masked())
		}
		compiled.sourceIPProfiles = append(compiled.sourceIPProfiles, compiledAssignment)
	}

	clientCertProfiles, err := compileClientCertProfiles(opts.Profiles.ClientCertificates)
	if err != nil {
		return compiled, err
	}
	compiled.clientCertProfiles = clientCertProfiles

	compiled.unixPeerProfiles = make([]compiledUnixPeerProfileAssignment, 0, len(opts.Profiles.UnixPeers))
	for _, assignment := range opts.Profiles.UnixPeers {
		compiled.unixPeerProfiles = append(compiled.unixPeerProfiles, compiledUnixPeerProfileAssignment{
			profile: strings.TrimSpace(assignment.Profile),
			uids:    append([]uint32(nil), assignment.UIDs...),
			gids:    append([]uint32(nil), assignment.GIDs...),
			pids:    append([]int32(nil), assignment.PIDs...),
		})
	}

	if len(compiled.sourceIPProfiles) > 0 {
		compiled.sourceIPProfileIndex = &sourceIPProfileIndex{
			entries: make(map[netip.Addr]*list.Element),
			order:   list.New(),
		}
	}
	if len(compiled.clientCertProfiles) > 0 {
		compiled.clientCertProfileIndex = &clientCertificateProfileIndex{
			entries: make(map[[sha256.Size]byte]*list.Element),
			order:   list.New(),
		}
	}
	if headerCredentials != nil {
		headerCredentials.exposure = headerCredentials.limiter.exposureSampler(headerCredentials.now, headerCredentials.entries)
	} else if opts.HeaderCredentials.Limiter != nil {
		opts.HeaderCredentials.Limiter.exposureSampler(nil, nil)
	}

	return compiled, nil
}

// compileClientCertProfiles converts the wire-format client-certificate
// profile assignments into the trimmed, parsed, normalized form that the
// matcher uses on the request path. Extracted from compileOptions so each
// SAN type — common names, DNS, IP, URI, SPIFFE, public-key pin — can be
// tested in isolation and so the parent function stays under 60 lines.
func compileClientCertProfiles(assignments []ClientCertificateProfileAssignment) ([]compiledClientCertificateProfileAssignment, error) {
	compiled := make([]compiledClientCertificateProfileAssignment, 0, len(assignments))
	for _, assignment := range assignments {
		c := compiledClientCertificateProfileAssignment{
			profile:             strings.TrimSpace(assignment.Profile),
			commonNames:         trimNonEmpty(assignment.CommonNames),
			dnsNames:            trimNonEmpty(assignment.DNSNames),
			ipAddresses:         make([]netip.Addr, 0, len(assignment.IPAddresses)),
			uriSANs:             make([]string, 0, len(assignment.URISANs)),
			spiffeIDs:           make([]string, 0, len(assignment.SPIFFEIDs)),
			publicKeySHA256Pins: make([]string, 0, len(assignment.PublicKeySHA256Pins)),
		}
		for _, value := range assignment.IPAddresses {
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil {
				return nil, fmt.Errorf("parse client certificate IP SAN %q: %w", value, err)
			}
			c.ipAddresses = append(c.ipAddresses, addr.Unmap())
		}
		for _, value := range assignment.URISANs {
			parsed, err := url.Parse(strings.TrimSpace(value))
			if err != nil {
				return nil, fmt.Errorf("parse client certificate URI SAN %q: %w", value, err)
			}
			c.uriSANs = append(c.uriSANs, parsed.String())
		}
		for _, value := range assignment.SPIFFEIDs {
			parsed, err := url.Parse(strings.TrimSpace(value))
			if err != nil {
				return nil, fmt.Errorf("parse client certificate SPIFFE ID %q: %w", value, err)
			}
			c.spiffeIDs = append(c.spiffeIDs, parsed.String())
		}
		for _, value := range assignment.PublicKeySHA256Pins {
			pin, err := pkipin.NormalizeSubjectPublicKeySHA256Pin(value)
			if err != nil {
				return nil, fmt.Errorf("parse client certificate public_key_sha256_pins entry %q: %w", value, err)
			}
			c.publicKeySHA256Pins = append(c.publicKeySHA256Pins, pin)
		}
		compiled = append(compiled, c)
	}
	return compiled, nil
}

// trimNonEmpty returns a new slice containing the trimmed, non-empty entries
// of the input. Used by client-certificate compilation to drop blank values
// without leaking them into the matcher.
func trimNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func withProfile(ctx context.Context, profile string) context.Context {
	return context.WithValue(ctx, contextKeyProfile, profile)
}

func withConnectionIdentity(ctx context.Context, identity connectionIdentity) context.Context {
	return context.WithValue(ctx, contextKeyConnectionIdentity, identity)
}

func withUnixPeerCredentials(ctx context.Context, creds unixPeerCredentials) context.Context {
	// Also publish the credentials through inbound, which the access and
	// audit loggers read to attribute each request to its Unix peer.
	ctx = inbound.WithPeerCredentials(ctx, inbound.PeerCredentials{UID: creds.UID, GID: creds.GID, PID: creds.PID})
	return withConnectionIdentity(ctx, connectionIdentity{unixPeer: &creds})
}

func unixPeerCredentialsFromContext(ctx context.Context) (unixPeerCredentials, bool) {
	identity, _ := ctx.Value(contextKeyConnectionIdentity).(connectionIdentity)
	if identity.unixPeer == nil {
		return unixPeerCredentials{}, false
	}
	return *identity.unixPeer, true
}

// ConnContext captures per-connection client identity selectors so request
// handlers can evaluate unix peer credentials alongside TLS identities.
func ConnContext(ctx context.Context, conn net.Conn) context.Context {
	creds, ok, err := peerCredentialsFromConn(conn)
	if err != nil {
		return withConnectionIdentity(ctx, connectionIdentity{unixPeerErr: err})
	}
	if !ok {
		return ctx
	}
	return withUnixPeerCredentials(ctx, creds)
}

// RequestProfile returns the named policy profile selected for the request.
func RequestProfile(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	value, _ := r.Context().Value(contextKeyProfile).(string)
	return value, value != ""
}

// RequestPrincipal returns the stable connection principal used to correlate
// security state across requests. A verified header credential wins, then verified mTLS identity over captured
// Unix peer credentials; when neither authentication mechanism is present,
// the server-observed remote host is the fallback. Source ports are never
// part of the result.
func RequestPrincipal(r *http.Request) (string, error) {
	return requestPrincipal(r, true)
}

// RequestPrincipalWithoutPID is RequestPrincipal for state that has to survive
// a client's next process: the Unix peer's pid is left out, because a CLI
// retry is a new process. Operator approvals bind to it. Everything else about
// the principal is the same, so it is exactly as strong as uid and gid are.
func RequestPrincipalWithoutPID(r *http.Request) (string, error) {
	return requestPrincipal(r, false)
}

func requestPrincipal(r *http.Request, withPID bool) (string, error) {
	if r == nil {
		return "", errors.New("client principal unavailable: nil request")
	}

	if id, ok := RequestCredentialID(r); ok {
		return "credential:" + id, nil
	}

	if leaf := clientCertificateLeaf(r); leaf != nil {
		fingerprint, ok := clientCertificateFingerprint(leaf)
		if !ok {
			return "", errors.New("client principal unavailable: verified certificate has no encoded form")
		}
		return fmt.Sprintf("mtls:sha256:%x", fingerprint), nil
	}

	identity, _ := r.Context().Value(contextKeyConnectionIdentity).(connectionIdentity)
	if identity.unixPeerErr != nil {
		return "", fmt.Errorf("client principal unavailable: read Unix peer credentials: %w", identity.unixPeerErr)
	}
	if identity.unixPeer != nil {
		peer := identity.unixPeer
		if !withPID {
			return fmt.Sprintf("unix:uid=%d;gid=%d", peer.UID, peer.GID), nil
		}
		return fmt.Sprintf("unix:uid=%d;gid=%d;pid=%d", peer.UID, peer.GID, peer.PID), nil
	}

	host, ok := normalizedRemoteHost(r.RemoteAddr)
	if !ok {
		return "", fmt.Errorf("client principal unavailable: invalid remote address %q", r.RemoteAddr)
	}
	return "remote:" + host, nil
}

func normalizedRemoteHost(remoteAddr string) (string, bool) {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return "", false
	}

	host := remoteAddr
	if splitHost, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = splitHost
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), true
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || len(host) > 253 {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	return host, true
}

func selectProfile(r *http.Request, clientIP netip.Addr, ipOK bool, compiled compiledOptions) (string, profileMatchStrategy, bool, error) {
	if profile, ok := matchClientCertificateProfile(r, compiled.clientCertProfiles, compiled.clientCertProfileIndex); ok {
		return profile, profileMatchStrategyClientCertificate, true, nil
	}
	if profile, ok, err := matchUnixPeerProfile(r, compiled.unixPeerProfiles); ok || err != nil {
		return profile, profileMatchStrategyUnixPeer, ok, err
	}
	if ipOK {
		if profile, ok := matchSourceIPProfile(clientIP, compiled.sourceIPProfiles, compiled.sourceIPProfileIndex); ok {
			return profile, profileMatchStrategySourceIP, true, nil
		}
	}
	if compiled.defaultProfile != "" {
		return compiled.defaultProfile, profileMatchStrategyDefaultProfile, true, nil
	}
	return "", "", false, nil
}

func matchSourceIPProfile(addr netip.Addr, assignments []compiledSourceIPProfileAssignment, index *sourceIPProfileIndex) (string, bool) {
	if cached, found := index.lookup(addr); found {
		return cached.profile, cached.ok
	}

	result := profileLookupResult{}
	for _, assignment := range assignments {
		for _, prefix := range assignment.cidrs {
			if prefix.Contains(addr) {
				result = profileLookupResult{profile: assignment.profile, ok: true}
				index.store(addr, result)
				return result.profile, result.ok
			}
		}
	}

	index.store(addr, result)
	return "", false
}

func matchClientCertificateProfile(r *http.Request, assignments []compiledClientCertificateProfileAssignment, index *clientCertificateProfileIndex) (string, bool) {
	leaf := clientCertificateLeaf(r)
	if leaf == nil {
		return "", false
	}

	fingerprint, fingerprintOK := clientCertificateFingerprint(leaf)
	if fingerprintOK {
		if cached, found := index.lookup(fingerprint); found {
			return cached.profile, cached.ok
		}
	}

	result := profileLookupResult{}
	for _, assignment := range assignments {
		if assignment.matches(leaf) {
			result = profileLookupResult{profile: assignment.profile, ok: true}
			if fingerprintOK {
				index.store(fingerprint, result)
			}
			return result.profile, result.ok
		}
	}
	if fingerprintOK {
		index.store(fingerprint, result)
	}
	return "", false
}

func clientCertificateLeaf(r *http.Request) *x509.Certificate {
	if r == nil || r.TLS == nil {
		return nil
	}
	if len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		return r.TLS.VerifiedChains[0][0]
	}
	return nil
}

func matchUnixPeerProfile(r *http.Request, assignments []compiledUnixPeerProfileAssignment) (string, bool, error) {
	if len(assignments) == 0 {
		return "", false, nil
	}
	identity, _ := r.Context().Value(contextKeyConnectionIdentity).(connectionIdentity)
	if identity.unixPeerErr != nil {
		return "", false, identity.unixPeerErr
	}
	creds, ok := unixPeerCredentialsFromContext(r.Context())
	if !ok {
		return "", false, nil
	}
	for _, assignment := range assignments {
		if assignment.matches(creds) {
			return assignment.profile, true, nil
		}
	}
	return "", false, nil
}

func (a compiledUnixPeerProfileAssignment) matches(creds unixPeerCredentials) bool {
	if !a.hasSelectors() {
		return false
	}
	if len(a.uids) > 0 && !containsUint32(a.uids, creds.UID) {
		return false
	}
	if len(a.gids) > 0 && !containsUint32(a.gids, creds.GID) {
		return false
	}
	if len(a.pids) > 0 && !containsInt32(a.pids, creds.PID) {
		return false
	}
	return true
}

func (a compiledUnixPeerProfileAssignment) hasSelectors() bool {
	return len(a.uids) > 0 || len(a.gids) > 0 || len(a.pids) > 0
}

func containsUint32(values []uint32, want uint32) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsInt32(values []int32, want int32) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (a compiledClientCertificateProfileAssignment) matches(cert *x509.Certificate) bool {
	if cert == nil || !a.hasSelectors() {
		return false
	}
	if len(a.commonNames) > 0 && !containsExact(a.commonNames, strings.TrimSpace(cert.Subject.CommonName)) {
		return false
	}
	if len(a.dnsNames) > 0 && !intersectsStrings(a.dnsNames, cert.DNSNames) {
		return false
	}
	if len(a.ipAddresses) > 0 && !certmatch.IntersectsIPAddrs(a.ipAddresses, cert.IPAddresses) {
		return false
	}
	uriSANs := certmatch.CertificateURIStrings(cert)
	if len(a.uriSANs) > 0 && !intersectsStrings(a.uriSANs, uriSANs) {
		return false
	}
	if len(a.spiffeIDs) > 0 && !intersectsStrings(a.spiffeIDs, uriSANs) {
		return false
	}
	if len(a.publicKeySHA256Pins) > 0 && !containsExact(a.publicKeySHA256Pins, pkipin.SubjectPublicKeySHA256Hex(cert)) {
		return false
	}
	return true
}

func (a compiledClientCertificateProfileAssignment) hasSelectors() bool {
	return len(a.commonNames) > 0 ||
		len(a.dnsNames) > 0 ||
		len(a.ipAddresses) > 0 ||
		len(a.uriSANs) > 0 ||
		len(a.spiffeIDs) > 0 ||
		len(a.publicKeySHA256Pins) > 0
}

func containsExact(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func intersectsStrings(allowed []string, actual []string) bool {
	for _, candidate := range actual {
		if containsExact(allowed, candidate) {
			return true
		}
	}
	return false
}

func clientCertificateFingerprint(cert *x509.Certificate) ([sha256.Size]byte, bool) {
	if cert == nil || len(cert.Raw) == 0 {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(cert.Raw), true
}

func (i *profileLRU[K]) lookup(key K) (profileLookupResult, bool) {
	if i == nil {
		return profileLookupResult{}, false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	elem, ok := i.entries[key]
	if !ok {
		return profileLookupResult{}, false
	}
	i.order.MoveToFront(elem)
	return elem.Value.(*profileLRUNode[K]).result, true
}

func (i *profileLRU[K]) store(key K, result profileLookupResult) {
	if i == nil {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if elem, ok := i.entries[key]; ok {
		elem.Value.(*profileLRUNode[K]).result = result
		i.order.MoveToFront(elem)
		return
	}
	if i.order.Len() >= profileIndexMaxSize {
		tail := i.order.Back()
		if tail != nil {
			delete(i.entries, tail.Value.(*profileLRUNode[K]).key)
			i.order.Remove(tail)
		}
	}
	node := &profileLRUNode[K]{key: key, result: result}
	i.entries[key] = i.order.PushFront(node)
}

func remoteIP(remoteAddr string) (netip.Addr, bool) {
	if remoteAddr == "" {
		return netip.Addr{}, false
	}

	host := remoteAddr
	if splitHost, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = splitHost
	}

	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func ipAllowed(addr netip.Addr, allowed []netip.Prefix) bool {
	for _, prefix := range allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func compileContainerLabelRules(labels map[string]string, labelPrefix string) ([]*filter.CompiledRule, bool, error) {
	return compileContainerLabelRulesWith(labels, labelPrefix, filter.CompileRule)
}

func compileContainerLabelRulesWith(
	labels map[string]string,
	labelPrefix string,
	compileRule func(filter.Rule) (*filter.CompiledRule, error),
) ([]*filter.CompiledRule, bool, error) {
	labels, err := effectiveACLLabels(labels, labelPrefix)
	if err != nil {
		return nil, true, err
	}
	if len(labels) == 0 {
		return nil, false, nil
	}

	// Sort the label keys before iterating so the compiled rule order,
	// error reporting, and first-match-wins evaluation stay deterministic
	// across runs. Go's map iteration is randomized on purpose, so without
	// this sort a container with multiple `com.sockguard.allow.*` labels
	// would see rule indices — and therefore the order in which validation
	// errors surface — change between requests. That drifts into a latent
	// flake and makes first-match-wins debugging confusing.
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	rules := make([]*filter.CompiledRule, 0)
	hasACLLabels := false
	index := 0
	for _, key := range keys {
		if !strings.HasPrefix(key, labelPrefix) {
			continue
		}
		hasACLLabels = true

		method, patterns, err := parseLabelGrant(key, labels[key], labelPrefix)
		if err != nil {
			return nil, true, err
		}

		for _, pattern := range patterns {
			rule, err := compileRule(filter.Rule{
				Methods: []string{method},
				Pattern: pattern,
				Action:  filter.ActionAllow,
				Index:   index,
			})
			if err != nil {
				return nil, true, fmt.Errorf("compile client ACL label %q: %w", key, err)
			}
			rules = append(rules, rule)
			index++
		}
	}

	return rules, hasACLLabels, nil
}

// parseLabelGrant validates one ACL label and returns the HTTP method its key
// names and the glob patterns its value lists. It is the single definition of
// a well-formed grant: the rule compiler and the delegation check both go
// through it, so a label one accepts is a label the other accepts.
func parseLabelGrant(key, value, labelPrefix string) (string, []string, error) {
	method, ok := labelMethod(key, labelPrefix)
	if !ok {
		return "", nil, fmt.Errorf("unsupported client ACL label %q", key)
	}

	patterns := splitLabelPatterns(value)
	if len(patterns) == 0 {
		return "", nil, fmt.Errorf("empty client ACL label %q", key)
	}

	for _, pattern := range patterns {
		// A label path has to be rooted for the same reason a configured
		// match.path does, plus one more: labels never pass through
		// config.Validate, so this is the only place the shape is checked.
		// It matters most for the deep wildcards. A rootless single-star
		// pattern like "containers/*" now simply matches nothing, but "**"
		// compiles to "^(?s:.*)$" and "*/**" to "^[^/]*(/(?s:.*))?$", both
		// of which match straight across the leading slash. A label reading
		// `com.sockguard.allow.get=**` would therefore grant every GET the
		// global policy allows instead of the one relative path its author
		// appears to have written, which defeats the per-client boundary
		// the label exists to draw. Refusing is fail-closed: the caller
		// logs this and answers 502 without reaching the proxy, exactly as
		// it does for a pattern that fails to compile.
		if !strings.HasPrefix(pattern, "/") {
			return "", nil, fmt.Errorf(
				"client ACL label %q path %q must start with '/': sockguard matches labels against the rooted request path, so write it as %q",
				key, pattern, "/"+pattern)
		}
	}
	return method, patterns, nil
}

func labelMethod(key, labelPrefix string) (string, bool) {
	switch strings.ToUpper(strings.TrimPrefix(key, labelPrefix)) {
	case http.MethodGet:
		return http.MethodGet, true
	case http.MethodHead:
		return http.MethodHead, true
	case http.MethodPost:
		return http.MethodPost, true
	case http.MethodPut:
		return http.MethodPut, true
	case http.MethodDelete:
		return http.MethodDelete, true
	case http.MethodPatch:
		return http.MethodPatch, true
	case http.MethodOptions:
		return http.MethodOptions, true
	case http.MethodConnect:
		return http.MethodConnect, true
	case http.MethodTrace:
		return http.MethodTrace, true
	default:
		return "", false
	}
}

func splitLabelPatterns(value string) []string {
	parts := strings.Split(value, ",")
	patterns := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		patterns = append(patterns, trimmed)
	}
	return patterns
}

func (r upstreamResolver) resolveClient(ctx context.Context, addr netip.Addr) (resolvedClient, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json", nil)
	if err != nil {
		return resolvedClient{}, false, fmt.Errorf("build container list request: %w", err)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return resolvedClient{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return resolvedClient{}, false, fmt.Errorf("docker container lookup status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var containers []listedContainer
	if err := json.NewDecoder(io.LimitReader(resp.Body, filter.ResponseBodyLimit())).Decode(&containers); err != nil {
		return resolvedClient{}, false, err
	}

	// The list spans every network, and two containers can hold the same
	// address in different ones. Taking the first match would hand this peer
	// whichever container Docker happened to list first, and with it that
	// container's label ACL. A peer address that more than one container
	// claims is only safe to resolve when they all carry the same labels,
	// since then no choice changes the outcome. Otherwise the lookup fails
	// closed rather than guessing.
	var match *listedContainer
	for i := range containers {
		container := &containers[i]
		if !containerHasIP(*container, addr) {
			continue
		}
		if match == nil {
			match = container
			continue
		}
		if !maps.Equal(match.Labels, container.Labels) {
			return resolvedClient{}, false, fmt.Errorf("client address %s is held by more than one container with different labels; refusing to pick one", addr)
		}
	}
	if match == nil {
		return resolvedClient{}, false, nil
	}
	// Verify the container is still live before caching. A container that
	// died between the list call and now may have already released its IP;
	// caching stale labels would apply the wrong profile to the new owner.
	if !r.isContainerLive(ctx, match.ID) {
		return resolvedClient{}, false, fmt.Errorf("container %s no longer live after IP resolution; retry", match.ID)
	}
	return resolvedClient{
		ID:     match.ID,
		Name:   firstContainerName(match.Names),
		Labels: match.Labels,
	}, true, nil
}

// imageLabels performs GET /images/{ref}/json and returns the labels baked
// into the image, the ones the daemon copies onto a container created from it.
// Podman answers the same compat route. Every failure is an error, a 404
// included, so the delegation check treats an unreadable image as a denial.
func (r upstreamResolver) imageLabels(ctx context.Context, ref string) (map[string]string, error) {
	path, ok := dockerresource.InspectPath(dockerresource.KindImage, ref)
	if !ok {
		return nil, fmt.Errorf("no inspect path for image %q", ref)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build image inspect request: %w", err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("docker image inspect status %d", resp.StatusCode)
	}
	return dockerresource.DecodeLabels(io.LimitReader(resp.Body, filter.ResponseBodyLimit()), dockerresource.KindImage)
}

// isContainerLive performs a GET /containers/{id}/json and returns true only
// when the daemon confirms the container still exists. A 404 or any transport
// error returns false; other non-200 responses also return false. The caller
// must not cache a result when this returns false.
//
// This is deliberately weaker than containerOwnsAddr and is used only on the
// resolve (cache MISS) path, where address ownership has already been read
// from the /containers/json response that produced the ID and the only
// remaining question is whether the container survived the round trip. The
// asymmetry is intentional: a false negative here is a hard denial that
// repeats on every request, while a false negative in containerOwnsAddr just
// drops a cache entry and re-resolves. Keeping the miss path on the check
// that cannot be broken by an inspect-body shape change trades a
// sub-millisecond recycle window for availability.
func (r upstreamResolver) isContainerLive(ctx context.Context, id string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return false
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// containerOwnsAddr performs a GET /containers/{id}/json and returns true only
// when the daemon still reports addr among that container's addresses. It is
// the cache's hit-path guard: existence is not sufficient, because `docker
// stop` leaves a container inspectable (200) while releasing its IP back to
// IPAM, which lets a new container claim the address inside the cache TTL.
//
// Fails closed to a re-resolve on every uncertainty — transport error, non-200
// status, or a body that will not decode — matching isContainerLive's posture.
// The body is bounded the same way the container-list path is; an inspect
// response is small, but it is still attacker-adjacent input.
func (r upstreamResolver) containerOwnsAddr(ctx context.Context, id string, addr netip.Addr) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return false
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return false
	}
	defer func() {
		// Drain a bounded remainder so the connection stays reusable, then close.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	var inspected inspectedContainer
	if err := json.NewDecoder(io.LimitReader(resp.Body, filter.ResponseBodyLimit())).Decode(&inspected); err != nil {
		return false
	}
	return inspectedContainerHasIP(inspected, addr)
}

func inspectedContainerHasIP(container inspectedContainer, addr netip.Addr) bool {
	settings := container.NetworkSettings
	if ipMatches(settings.IPAddress, addr) || ipMatches(settings.GlobalIPv6Address, addr) {
		return true
	}
	for _, network := range settings.Networks {
		if ipMatches(network.IPAddress, addr) || ipMatches(network.GlobalIPv6Address, addr) {
			return true
		}
	}
	return false
}

func containerHasIP(container listedContainer, addr netip.Addr) bool {
	for _, network := range container.NetworkSettings.Networks {
		if ipMatches(network.IPAddress, addr) || ipMatches(network.GlobalIPv6Address, addr) {
			return true
		}
	}
	return false
}

func ipMatches(raw string, want netip.Addr) bool {
	if raw == "" {
		return false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	return addr.Unmap() == want
}

func firstContainerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return strings.TrimPrefix(names[0], "/")
}

func clientName(client resolvedClient) string {
	if client.Name != "" {
		return client.Name
	}
	return client.ID
}
