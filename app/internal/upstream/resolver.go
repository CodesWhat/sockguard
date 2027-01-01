package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNoEndpoints is returned by a Resolver that was constructed without any
// endpoints. Config validation prevents this in practice.
var ErrNoEndpoints = errors.New("upstream: no endpoints configured")

// ErrPathEscapesPrefix is returned for a request that carries a ".." path
// segment through an endpoint with a configured base path. Policy matches the
// path after path.Clean, which drops a ".." at the API root. The upstream path
// is the prefix joined to the uncleaned original, and a gateway that cleans
// that combination resolves the same ".." against the prefix instead, landing
// on a route outside it. It is request-scoped: it never demotes an endpoint.
var ErrPathEscapesPrefix = errors.New("upstream: request path would leave the configured endpoint prefix")

// Dialer is the connect-only seam used by liveness checks. *Resolver implements
// it without applying an HTTP base path because these probes exchange no HTTP.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// RequestDialer is the raw HTTP connection seam used by upgrade paths. It
// returns a connection and a cloned request rewritten for the same endpoint,
// binding endpoint selection and its URL prefix into one race-free operation.
type RequestDialer interface {
	DialRequest(ctx context.Context, req *http.Request) (net.Conn, *http.Request, error)
}

const (
	defaultMaxIdleConns          = 100
	defaultMaxIdleConnsPerHost   = 100
	defaultIdleConnTimeout       = 90 * time.Second
	defaultResponseHeaderTimeout = 30 * time.Second
	defaultProbeInterval         = 5 * time.Second
	defaultProbeTimeout          = 2 * time.Second
)

// dial establishes a connection to the endpoint. For a TLS endpoint it completes
// the TLS handshake inside the dialer and returns the wrapped *tls.Conn, so every
// consumer can treat the upstream as plain HTTP over an already-encrypted pipe —
// the ReverseProxy rewrites the request scheme to "http", which would otherwise
// suppress transport-level TLS.
func (e Endpoint) dial(ctx context.Context) (net.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, e.Network, e.Address)
	if err != nil {
		return nil, err
	}
	if e.TLSConfig == nil {
		return raw, nil
	}
	tconn := tls.Client(raw, e.TLSConfig)
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tconn, nil
}

// newTransport builds the pooled HTTP transport for one endpoint. Pool settings
// match the historical single-socket proxy transport so per-endpoint behavior is
// identical to the pre-multi-host proxy. TLS is handled inside dial, so the
// transport itself carries no TLSClientConfig.
func (e Endpoint) newTransport(responseHeaderTimeout time.Duration) *http.Transport {
	ep := e
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return ep.dial(ctx)
		},
		MaxIdleConns:          defaultMaxIdleConns,
		MaxIdleConnsPerHost:   defaultMaxIdleConnsPerHost,
		IdleConnTimeout:       defaultIdleConnTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
}

type endpointState struct {
	index     int
	ep        Endpoint
	transport *http.Transport
	// longTransport is the same endpoint without a response-header deadline. It
	// serves requests marked long-lived (see MarkLongLived), whose daemon-side
	// work (container stop, prune, system/df) sends no headers until it finishes.
	longTransport *http.Transport
	// mu serializes setHealth's swap-and-notify so a flapping endpoint never
	// fires OnChange in an order that contradicts the final healthy value.
	// Routing reads (healthy/known Load) stay lock-free.
	mu      sync.Mutex
	healthy atomic.Bool
	known   atomic.Bool
	// reprobing gates the asynchronous re-probe demote() launches to at most one
	// in-flight goroutine per endpoint, so a dead endpoint under heavy traffic
	// cannot spawn a goroutine/FD storm.
	reprobing atomic.Bool
}

type longLivedKey struct{}

// MarkLongLived returns a context that tells the Resolver to send the request
// over the endpoint's transport without a response-header deadline. The proxy
// marks requests whose daemon-side work legitimately sends no headers until it
// completes (container stop/restart, prune, system/df, and the other
// long-lived endpoints).
func MarkLongLived(ctx context.Context) context.Context {
	return context.WithValue(ctx, longLivedKey{}, true)
}

func isMarkedLongLived(ctx context.Context) bool {
	v, _ := ctx.Value(longLivedKey{}).(bool)
	return v
}

// transportFor picks the pooled transport for req: the header-deadline-free
// one for long-lived requests, the bounded one otherwise.
func (s *endpointState) transportFor(req *http.Request) *http.Transport {
	if isMarkedLongLived(req.Context()) {
		return s.longTransport
	}
	return s.transport
}

// Options configures a Resolver's health loop and observation hooks.
type Options struct {
	// Interval is the active health-probe period. Zero uses defaultProbeInterval;
	// negative disables continuous probing (a single startup probe still runs).
	Interval time.Duration
	// Timeout bounds each probe. Zero uses defaultProbeTimeout.
	Timeout time.Duration
	// Logger receives endpoint up/down transition logs. Nil disables logging.
	Logger *slog.Logger
	// OnChange is invoked on every endpoint health transition (and on the first
	// known result per endpoint), for metrics. It must be non-blocking and safe
	// for concurrent calls across endpoints.
	OnChange func(ep Endpoint, healthy bool)
	// Probe overrides the default connect-level probe. The default dials the
	// endpoint (completing the TLS handshake for TLS endpoints) and closes it.
	// Overrides must honor the context and support concurrent calls.
	Probe func(ctx context.Context, ep Endpoint) error
	// ResponseHeaderTimeout bounds the wait for upstream response headers on
	// ordinary requests. Zero uses defaultResponseHeaderTimeout (30s); negative
	// disables the deadline. Requests marked long-lived always skip it.
	ResponseHeaderTimeout time.Duration
}

// Resolver routes upstream connections to the first healthy endpoint in an
// ordered list, with automatic failover driven by a background health loop. A
// single-endpoint Resolver (the common case, including the legacy local socket)
// always routes to that endpoint; failover logic is inert.
//
// It implements http.RoundTripper for the reverse proxy and HTTP side channels,
// exposes DialRequest for raw HTTP upgrade paths, and keeps DialContext for
// connect-only probes. Request failures demote the selected endpoint so the next
// request routes elsewhere; requests are never retried because Docker writes are
// not idempotent.
type Resolver struct {
	states   []*endpointState
	interval time.Duration
	timeout  time.Duration
	logger   *slog.Logger
	onChange func(ep Endpoint, healthy bool)
	probe    func(ctx context.Context, ep Endpoint) error
	started  atomic.Bool
	// baseCtx is the Start context (nil until Start runs; reprobeBaseContext
	// falls back to context.Background until then). demote's re-probe goroutines
	// derive from it so they unwind promptly on shutdown instead of outliving the
	// resolver by up to one probe timeout.
	baseCtx atomic.Pointer[context.Context]
}

// New builds a Resolver over the ordered endpoints. The first endpoint is the
// preferred primary; later endpoints are failover targets for the same logical
// daemon. It returns ErrNoEndpoints when endpoints is empty.
func New(endpoints []Endpoint, opts Options) (*Resolver, error) {
	if len(endpoints) == 0 {
		return nil, ErrNoEndpoints
	}
	headerTimeout := opts.ResponseHeaderTimeout
	switch {
	case headerTimeout == 0:
		headerTimeout = defaultResponseHeaderTimeout
	case headerTimeout < 0:
		headerTimeout = 0
	}
	states := make([]*endpointState, len(endpoints))
	for i, ep := range endpoints {
		states[i] = &endpointState{
			index:         i,
			ep:            ep,
			transport:     ep.newTransport(headerTimeout),
			longTransport: ep.newTransport(0),
		}
	}

	interval := opts.Interval
	if interval == 0 {
		interval = defaultProbeInterval
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	probe := opts.Probe
	if probe == nil {
		probe = defaultProbe
	}

	return &Resolver{
		states:   states,
		interval: interval,
		timeout:  timeout,
		logger:   opts.Logger,
		onChange: opts.OnChange,
		probe:    probe,
	}, nil
}

// SetOnChange installs the endpoint health transition callback after
// construction, chained after any Options.OnChange. It must be called before
// Start and the callback must be non-blocking.
func (r *Resolver) SetOnChange(fn func(ep Endpoint, healthy bool)) {
	prev := r.onChange
	if prev == nil {
		r.onChange = fn
		return
	}
	r.onChange = func(ep Endpoint, healthy bool) {
		prev(ep, healthy)
		fn(ep, healthy)
	}
}

// NewSingleSocket returns a Resolver with one local unix-socket endpoint and no
// continuous health probing — a drop-in for the historical single-socket dial
// path used by the legacy constructors and by tests. Its Active endpoint is
// always the socket, so failover logic stays inert.
func NewSingleSocket(socketPath string) *Resolver {
	r, _ := New([]Endpoint{{Name: socketPath, Network: "unix", Address: socketPath}}, Options{Interval: -1})
	return r
}

// defaultProbe verifies liveness by dialing the endpoint (and completing the TLS
// handshake for TLS endpoints) and closing the connection immediately.
func defaultProbe(ctx context.Context, ep Endpoint) error {
	conn, err := ep.dial(ctx)
	if err != nil {
		return err
	}
	return conn.Close()
}

// Endpoints returns the configured endpoints in preference order.
func (r *Resolver) Endpoints() []Endpoint {
	out := make([]Endpoint, len(r.states))
	for i, s := range r.states {
		out[i] = s.ep
	}
	return out
}

// EndpointRoundTripper returns an http.RoundTripper that reaches the
// endpoint at index i specifically, bypassing health-based selection. It
// reuses that endpoint's pooled transport and base-path rewriting — the same
// machinery RoundTrip uses for the active endpoint — so a caller that must
// probe every configured endpoint individually (upstream flavor detection is
// the only one today) gets identical TLS and unix-socket dialing behavior
// without duplicating it. It returns an error when i is out of range.
func (r *Resolver) EndpointRoundTripper(i int) (http.RoundTripper, error) {
	if i < 0 || i >= len(r.states) {
		return nil, fmt.Errorf("upstream: endpoint index %d out of range (%d endpoints)", i, len(r.states))
	}
	return endpointRoundTripper{state: r.states[i]}, nil
}

// endpointRoundTripper routes to one specific endpoint's pooled transport,
// unlike Resolver.RoundTrip which selects the active endpoint by health.
type endpointRoundTripper struct {
	state *endpointState
}

func (rt endpointRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := rt.state.ep.confineToBasePath(req); err != nil {
		return nil, err
	}
	return rt.state.transportFor(req).RoundTrip(rt.state.ep.requestWithBasePath(req))
}

// CheckReachable probes every endpoint concurrently, seeding their health state,
// and returns nil when at least one endpoint answers. When all endpoints fail it
// returns an aggregated error naming each unreachable endpoint. This lets a
// multi-endpoint failover set boot as long as one daemon responds, while a
// fully dark upstream still fails fast at startup.
func (r *Resolver) CheckReachable(ctx context.Context) error {
	if len(r.states) == 0 {
		return ErrNoEndpoints
	}
	errs := make([]error, len(r.states))
	r.probeEndpoints(ctx, errs)
	for _, err := range errs {
		if err == nil {
			return nil
		}
	}
	failures := make([]string, 0, len(r.states))
	for i, err := range errs {
		failures = append(failures, fmt.Sprintf("%s: %v", r.states[i].ep.String(), err))
	}
	return fmt.Errorf("no upstream endpoint reachable: %s", strings.Join(failures, "; "))
}

// Active returns the endpoint requests currently route to: the first
// known-healthy endpoint, else the first not-yet-probed endpoint, else the
// primary as a last resort so a request is still attempted.
func (r *Resolver) Active() Endpoint {
	if s := r.activeState(); s != nil {
		return s.ep
	}
	return Endpoint{}
}

func (r *Resolver) activeState() *endpointState {
	var firstUnknown *endpointState
	for _, s := range r.states {
		if s.known.Load() && s.healthy.Load() {
			return s
		}
		if firstUnknown == nil && !s.known.Load() {
			firstUnknown = s
		}
	}
	if firstUnknown != nil {
		return firstUnknown
	}
	if len(r.states) > 0 {
		return r.states[0]
	}
	return nil
}

// RoundTrip implements http.RoundTripper, routing the request to its pinned
// endpoint's pooled transport, or the active endpoint if unpinned. A client
// disconnect or request_timeout deadline leaves endpoint health unchanged.
func (r *Resolver) RoundTrip(req *http.Request) (*http.Response, error) {
	s, err := r.requestState(PinnedEndpoint(req.Context()))
	if err != nil {
		return nil, err
	}
	if err := s.ep.confineToBasePath(req); err != nil {
		return nil, err
	}
	resp, err := s.transportFor(req).RoundTrip(s.ep.requestWithBasePath(req))
	if err != nil && !isRequestScopedError(err) {
		r.demote(s)
	}
	if err == nil && resp != nil {
		// Response-side policy classifies the client-visible Docker route. The
		// endpoint prefix is a transport detail and must not make redaction or
		// query-sensitive attestation gates fall through.
		resp.Request = req
	}
	return resp, err
}

// DialRequest dials the pinned endpoint from ctx or req, falling back to
// active selection when neither is pinned. It returns a cloned request with
// the same endpoint's base path applied. Raw HTTP upgrade callers must use the returned request.
// A concurrent health transition can change Active to a different endpoint.
func (r *Resolver) DialRequest(ctx context.Context, req *http.Request) (net.Conn, *http.Request, error) {
	if req == nil || req.URL == nil {
		return nil, nil, errors.New("upstream: request URL is nil")
	}
	pinned := PinnedEndpoint(ctx)
	if requestPin := PinnedEndpoint(req.Context()); requestPin.resolver != nil {
		if pinned.resolver != nil && pinned != requestPin {
			return nil, nil, errors.New("upstream: conflicting endpoint affinity for raw dial")
		}
		pinned = requestPin
	}
	s, err := r.requestState(pinned)
	if err != nil {
		return nil, nil, err
	}
	if err := s.ep.confineToBasePath(req); err != nil {
		return nil, nil, err
	}
	upstreamReq := s.ep.requestWithBasePath(req)
	conn, err := s.ep.dial(ctx)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			r.demote(s)
		}
		return nil, nil, err
	}
	return conn, upstreamReq, nil
}

// confineToBasePath refuses a request whose path contains a ".." segment when
// the endpoint has a base path. The decoded path is checked, so an encoded
// "%2e%2e" is caught too, and a Docker API client never has a reason to send
// one. Endpoints without a prefix are unaffected: there is nothing to leave.
func (e Endpoint) confineToBasePath(req *http.Request) error {
	if req == nil || req.URL == nil || (e.BasePath == "" && e.RawBasePath == "") {
		return nil
	}
	for segment := range strings.SplitSeq(req.URL.Path, "/") {
		if segment == ".." {
			return ErrPathEscapesPrefix
		}
	}
	return nil
}

func (e Endpoint) requestWithBasePath(req *http.Request) *http.Request {
	if req == nil || req.URL == nil || (e.BasePath == "" && e.RawBasePath == "") {
		return req
	}
	clone := new(http.Request)
	*clone = *req
	urlCopy := *req.URL
	clone.URL = &urlCopy

	base := &url.URL{Path: e.BasePath, RawPath: e.RawBasePath}
	clone.URL.Path, clone.URL.RawPath = joinURLPath(base, req.URL)
	return clone
}

// joinURLPath is slash-boundary concatenation, not path.Join: Docker request
// paths and their percent-encoding must reach the daemon without cleaning dot
// segments or decoding escaped separators.
func joinURLPath(base, request *url.URL) (string, string) {
	if base.RawPath == "" && request.RawPath == "" {
		return joinPath(base.Path, request.Path), ""
	}
	baseEscaped := base.EscapedPath()
	requestEscaped := request.EscapedPath()
	baseSlash := strings.HasSuffix(base.Path, "/")
	requestSlash := strings.HasPrefix(request.Path, "/")
	switch {
	case baseSlash && requestSlash:
		return base.Path + request.Path[1:], baseEscaped + requestEscaped[1:]
	case !baseSlash && !requestSlash:
		return base.Path + "/" + request.Path, baseEscaped + "/" + requestEscaped
	default:
		return base.Path + request.Path, baseEscaped + requestEscaped
	}
}

func joinPath(base, request string) string {
	baseSlash := strings.HasSuffix(base, "/")
	requestSlash := strings.HasPrefix(request, "/")
	switch {
	case baseSlash && requestSlash:
		return base + request[1:]
	case !baseSlash && !requestSlash:
		return base + "/" + request
	default:
		return base + request
	}
}

// DialContext dials the active endpoint, returning a raw (TLS-wrapped where
// applicable) net.Conn for connect-only consumers. The network/address
// arguments are ignored; the endpoint is chosen by health. A dial that exceeds the caller's
// dial deadline DOES demote (a slow/dead endpoint is a reachability signal),
// but an explicit cancellation (context.Canceled) does not.
func (r *Resolver) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	s := r.activeState()
	if s == nil {
		return nil, ErrNoEndpoints
	}
	conn, err := s.ep.dial(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		r.demote(s)
	}
	return conn, err
}

// isRequestScopedError reports whether err originates from the request's own
// context (client cancellation or the per-request deadline) rather than an
// upstream-side failure. Such errors must not demote the active endpoint.
func isRequestScopedError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// demote marks an endpoint unhealthy after a live request/dial failure so the
// next request routes elsewhere. It is a no-op for a single-endpoint resolver
// (there is nowhere to fail over to, so flapping the only endpoint's state would
// just add noise) and triggers an asynchronous re-probe so a transient blip
// recovers without waiting a full interval. The re-probe is gated to one
// in-flight goroutine per endpoint (reprobing CAS) so a dead endpoint under
// heavy traffic cannot spawn a goroutine/FD storm, and it derives from the
// resolver's Start context so it unwinds on shutdown.
func (r *Resolver) demote(s *endpointState) {
	if len(r.states) < 2 {
		return
	}
	r.setHealth(context.Background(), s, false)
	if !s.reprobing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.reprobing.Store(false)
		ctx, cancel := context.WithTimeout(r.reprobeBaseContext(), r.timeout)
		defer cancel()
		r.setHealth(ctx, s, r.probe(ctx, s.ep) == nil)
	}()
}

// reprobeBaseContext returns the resolver's Start context, or context.Background
// when Start has not run yet (the demote path can fire on a request that races
// startup, or in tests that never call Start).
func (r *Resolver) reprobeBaseContext() context.Context {
	if p := r.baseCtx.Load(); p != nil {
		return *p
	}
	return context.Background()
}

// Start launches the background health loop. It is idempotent; the loop exits
// when ctx is canceled.
func (r *Resolver) Start(ctx context.Context) {
	if !r.started.CompareAndSwap(false, true) {
		return
	}
	r.baseCtx.Store(&ctx)
	go r.loop(ctx)
}

func (r *Resolver) loop(ctx context.Context) {
	r.probeAll(ctx)
	if r.interval < 0 {
		return
	}
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.probeAll(ctx)
		}
	}
}

func (r *Resolver) probeAll(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	r.probeEndpoints(ctx, nil)
}

// probeEndpoints runs one concurrent probe per configured endpoint so a stalled
// daemon cannot spend the shared deadline before the other probes start. When
// errs is supplied, each probe writes to its own slot in configuration order.
func (r *Resolver) probeEndpoints(ctx context.Context, errs []error) {
	var wg sync.WaitGroup
	for i, s := range r.states {
		wg.Go(func() {
			pctx, cancel := context.WithTimeout(ctx, r.timeout)
			defer cancel()
			err := r.probe(pctx, s.ep)
			if errs != nil {
				errs[i] = err
			}
			r.setHealth(pctx, s, err == nil)
		})
	}
	wg.Wait()
}

func (r *Resolver) setHealth(ctx context.Context, s *endpointState, healthy bool) {
	// Serialize the swap-and-notify so concurrent probes (background loop + a
	// demote re-probe) can't fire onChange in an order that contradicts the
	// final healthy value. Routing reads stay lock-free on the atomics.
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.healthy.Swap(healthy)
	first := !s.known.Swap(true)
	if !first && was == healthy {
		return
	}
	if r.logger != nil {
		level := slog.LevelInfo
		if !healthy {
			level = slog.LevelWarn
		}
		r.logger.LogAttrs(ctx, level, "upstream endpoint health changed",
			slog.String("endpoint", s.ep.String()),
			slog.Bool("healthy", healthy),
		)
	}
	if r.onChange != nil {
		r.onChange(s.ep, healthy)
	}
}
