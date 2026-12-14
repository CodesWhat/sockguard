package ownership

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/glob"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// ImplicitVolumesCreate is the Options.ImplicitVolumes value that has the
// proxy create a missing named volume, stamped with the owner label, before a
// container create that references it is forwarded. Any other value is the
// default: a reference to a volume nothing holds is refused with a 404. The
// value mirrors config.OwnershipImplicitVolumesCreate.
const ImplicitVolumesCreate = "create"

// implicitVolumeNamePattern is the name grammar both engines accept for a
// named volume. A source that doesn't match is a path, a relative path or
// junk, never an implicitly created volume, so it keeps the 404 a missing
// reference gets.
var implicitVolumeNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

const reasonCodeOwnerVolumeExecutorMissing = "owner_volume_executor_missing"

const (
	implicitVolumeSource           = "container create implicit volume"
	implicitVolumeDenyDriver       = "owner policy denied implicit creation of volume %q: its mount sets a volume driver or driver options, so create it through POST /volumes/create first"
	implicitVolumeDenyVolumeDriver = "owner policy denied implicit creation of volume %q: HostConfig.VolumeDriver names a driver other than local, so create it through POST /volumes/create first"
)

// implicitVolumeCandidates are the named volumes one container create (or
// libpod pod create) references, with what Docker would have created each one
// with. They are collected whether or not implicit creation is on, because the
// body is only decoded once; Options.ImplicitVolumes decides whether they are
// used.
type implicitVolumeCandidates struct {
	// names are the distinct volume names, in first-seen order, spelled
	// exactly as the body spells them. Nothing is trimmed: Docker sees the
	// bytes the client sent, so a padded name is a different name, and it
	// fails the name grammar and keeps its 404.
	names []string
	seen  map[string]struct{}
	// labels are the labels a Mounts[].VolumeOptions.Labels entry asked for.
	labels map[string]map[string]string
	// refuse maps a name to why the proxy won't create it: its mount carries
	// a driver, driver options or volume options.
	refuse map[string]string
	// noCreate holds the names a bind mode marks nocreate. Docker is told not
	// to create those, so the proxy doesn't plan them either.
	noCreate map[string]struct{}
	// volumeDriverRefusal is set when HostConfig.VolumeDriver names a driver
	// other than local. Docker applies it to every volume the create makes.
	volumeDriverRefusal bool
}

// full reports whether the candidates have reached the reference cap. The
// body's references are capped at embeddedReferencesMax and refused past it,
// so collecting more is wasted work.
func (c *implicitVolumeCandidates) full() bool {
	return len(c.names) >= embeddedReferencesMax
}

// add records a candidate and reports whether name is one, which it isn't
// when the cap is already reached by other names.
func (c *implicitVolumeCandidates) add(name string, labels map[string]string, refuse string) bool {
	if name == "" {
		return false
	}
	if _, dup := c.seen[name]; !dup {
		if c.full() {
			return false
		}
		if c.seen == nil {
			c.seen = map[string]struct{}{}
		}
		c.seen[name] = struct{}{}
		c.names = append(c.names, name)
	}
	if len(labels) > 0 {
		if c.labels == nil {
			c.labels = map[string]map[string]string{}
		}
		if c.labels[name] == nil {
			c.labels[name] = maps.Clone(labels)
		}
	}
	if refuse != "" {
		if c.refuse == nil {
			c.refuse = map[string]string{}
		}
		if c.refuse[name] == "" {
			c.refuse[name] = refuse
		}
	}
	return true
}

// markNoCreate marks a candidate nocreate. Only a name already collected is
// marked, so the set is bounded by the same cap as the candidates.
func (c *implicitVolumeCandidates) markNoCreate(name string) {
	if _, ok := c.seen[name]; !ok {
		return
	}
	if c.noCreate == nil {
		c.noCreate = map[string]struct{}{}
	}
	c.noCreate[name] = struct{}{}
}

// refusalFor is the reason the proxy won't create name, or "".
func (c *implicitVolumeCandidates) refusalFor(name string) string {
	if reason := c.refuse[name]; reason != "" {
		return reason
	}
	if c.volumeDriverRefusal {
		return fmt.Sprintf(implicitVolumeDenyVolumeDriver, name)
	}
	return ""
}

// collectCompatImplicitVolumes reads the named volumes a Docker-compatible
// container create references: the sources of HostConfig.Binds entries that
// aren't paths, and the sources of Type=volume HostConfig.Mounts entries. The
// sources are the same ones collectContainerCreateEmbeddedReferences turns
// into volume references, so a candidate always has a matching reference to
// stand in for.
//
// Mounts[].VolumeOptions.Labels are carried to the create. A DriverConfig
// with a name other than local, or with options, is refused instead of passed
// through: the proxy creates the volume on its own account, outside the
// request filter, and a local volume with type=none,o=bind,device=<path> is a
// bind mount of a host path that allowed_bind_mounts never saw. The same goes
// for HostConfig.VolumeDriver. See the refusal text for the way out.
func collectCompatImplicitVolumes(decoded map[string]any) *implicitVolumeCandidates {
	c := collectCompatImplicitVolumeCandidates(decoded)
	if len(c.names) == 0 {
		return nil
	}
	return c
}

// collectCompatImplicitVolumeCandidates is collectCompatImplicitVolumes
// without the empty-result nil, so a caller adding more sources keeps the
// VolumeDriver refusal this pass recorded.
func collectCompatImplicitVolumeCandidates(decoded map[string]any) *implicitVolumeCandidates {
	c := &implicitVolumeCandidates{}
	for _, hostConfig := range filter.FoldedObjects(decoded, "HostConfig") {
		for _, driver := range filter.FoldedStrings(hostConfig, "VolumeDriver") {
			if d := strings.TrimSpace(driver); d != "" && d != "local" {
				c.volumeDriverRefusal = true
			}
		}
		for _, binds := range filter.FoldedArrays(hostConfig, "Binds") {
			for _, value := range binds {
				bind, ok := value.(string)
				if !ok {
					continue
				}
				source, rest, ok := strings.Cut(bind, ":")
				if !ok || source == "" || strings.HasPrefix(source, "/") {
					continue
				}
				if c.add(source, nil, "") && bindModeNoCreate(rest) {
					c.markNoCreate(source)
				}
			}
		}
		for _, mounts := range filter.FoldedArrays(hostConfig, "Mounts") {
			for _, value := range mounts {
				mount, ok := value.(map[string]any)
				if !ok || !filter.FoldedStringEquals(mount, "Type", "volume") {
					continue
				}
				labels, refuse := mountVolumeOptions(mount)
				for _, source := range filter.FoldedStrings(mount, "Source") {
					name := source
					reason := ""
					if refuse {
						reason = fmt.Sprintf(implicitVolumeDenyDriver, name)
					}
					c.add(name, labels, reason)
				}
			}
		}
	}
	return c
}

// bindModeNoCreate reports whether the mode part of a bind entry
// ("dest[:mode]") carries nocreate, which tells Docker not to create the
// mount source. The proxy leaves such a volume's missing-volume behavior
// alone.
func bindModeNoCreate(rest string) bool {
	_, mode, ok := strings.Cut(rest, ":")
	if !ok {
		return false
	}
	for _, m := range strings.Split(mode, ",") {
		if strings.EqualFold(strings.TrimSpace(m), "nocreate") {
			return true
		}
	}
	return false
}

// mountVolumeOptions reads the labels a volume mount asks for and reports
// whether it carries a driver or driver options the proxy won't pass on.
func mountVolumeOptions(mount map[string]any) (map[string]string, bool) {
	var labels map[string]string
	refuse := false
	for _, options := range filter.FoldedObjects(mount, "VolumeOptions") {
		for _, raw := range filter.FoldedObjects(options, "Labels") {
			for key, value := range raw {
				if text, ok := value.(string); ok {
					if labels == nil {
						labels = map[string]string{}
					}
					labels[key] = text
				}
			}
		}
		for _, driverConfig := range filter.FoldedObjects(options, "DriverConfig") {
			for _, name := range filter.FoldedStrings(driverConfig, "Name") {
				if d := strings.TrimSpace(name); d != "" && d != "local" {
					refuse = true
				}
			}
			for _, opts := range filter.FoldedObjects(driverConfig, "Options") {
				if len(opts) > 0 {
					refuse = true
				}
			}
		}
	}
	return labels, refuse
}

// volumeWriteSentinel is the lock name a volume prune and every request that
// may implicitly create a volume share. It sorts before any volume name, so
// KeyedLocks.Acquire takes it first and then the names in order, the one fixed
// order every request uses. A prune can't name the volumes it removes, so it takes this
// one key, and so does each request that may create a volume, which keeps a
// prune from removing a volume created for a container create that hasn't
// been forwarded yet. It can't collide with a volume name: "*" fails the name
// grammar.
const volumeWriteSentinel = "*"

// withVolumeLocks adds the names an implicit create may make to the request's
// create locks: each candidate's own name and the volume write key. It returns
// the references unchanged for a request that can't create a volume.
//
// Volume deletes and prunes take their locks in the terminal handler, whatever
// the ownership settings (see VolumeCreateExecutor.Wrap).
func (refs *ownershipRequestReferences) withVolumeLocks(opts Options) *ownershipRequestReferences {
	if !opts.implicitVolumesOn() {
		return refs
	}
	c, _ := refs.implicitCandidates()
	if c == nil {
		return refs
	}
	added := false
	for _, name := range c.names {
		if implicitVolumeNamePattern.MatchString(name) {
			refs.addLockName(dockerresource.KindVolume, name)
			refs.volumeLockKeys++
			added = true
		}
	}
	if added {
		refs.addLockName(dockerresource.KindVolume, volumeWriteSentinel)
		refs.volumeLockKeys++
	}
	return refs
}

// implicitCandidates returns the request's candidates and whether they came
// from a libpod create.
func (refs *ownershipRequestReferences) implicitCandidates() (*implicitVolumeCandidates, bool) {
	if refs == nil {
		return nil, false
	}
	if refs.implicitVolumes != nil {
		return refs.implicitVolumes, false
	}
	if refs.libpodCreate != nil && refs.libpodCreate.implicitVolumes != nil {
		return refs.libpodCreate.implicitVolumes, true
	}
	return nil, false
}

// compileImplicitVolumeNames compiles the name globs, anchored to the whole
// name, with the same glob semantics the other name lists use. An entry that
// doesn't compile is dropped; config validation refuses one before it gets
// here, so a dropped entry can only narrow what gets created.
func compileImplicitVolumeNames(patterns []string) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, pattern := range patterns {
		re, err := regexp.Compile("^" + glob.ToRegexString(pattern) + "$")
		if err != nil {
			continue
		}
		out = append(out, re)
	}
	return out
}

// implicitVolumeNameAllowed reports whether a missing volume name may be
// created: always when no allowlist is set, otherwise only on a match. A list
// whose entries all failed to compile allows nothing.
func (o Options) implicitVolumeNameAllowed(name string) bool {
	if len(o.ImplicitVolumeNames) == 0 {
		return true
	}
	matchers := o.implicitVolumeNameMatchers
	if matchers == nil {
		matchers = compileImplicitVolumeNames(o.ImplicitVolumeNames)
	}
	for _, re := range matchers {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

func (o Options) implicitVolumesOn() bool {
	return o.ImplicitVolumes == ImplicitVolumesCreate && o.createVolume != nil && !o.AllOwners
}

// requestVersionPrefix returns the API version prefix of a request path
// ("/v5.0.0", "/v1.45"), or "" when it has none. The volume calls the proxy
// makes carry it, so they reach the daemon at the version the client chose.
func requestVersionPrefix(rawPath string) string {
	p := apipath.CanonicalizePath(rawPath)
	return p[:len(p)-len(apipath.StripVersionPrefix(p))]
}

type plannedVolume struct {
	name   string
	labels map[string]string
}

// implicitVolumePlan is the volumes a request will have created once it is
// authorized.
type implicitVolumePlan struct {
	libpod        bool
	versionPrefix string
	create        []plannedVolume
	opts          Options
	// inspect re-reads a volume when its create fails.
	inspect func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error)
}

// planImplicitVolumes finds which candidate volumes don't exist. It returns
// nil when implicit creation is off or nothing is missing.
//
// A missing volume is taken out of the references the authorization pass
// resolves, because it can't resolve yet and the plan covers it: it gets
// created, stamped, and the response read back before the request is
// forwarded (see apply). A volume that exists stays in the references, so an
// existing foreign or unowned volume is denied exactly as it is without this
// setting. A missing volume the proxy won't create (a driver, driver options
// or volume options on it) sets refs.denyReason, which refuses the request as
// a 403. A name a bind marks nocreate is left alone and keeps its 404.
//
// Nothing is created here. A request the authorization pass refuses for any
// other reason leaves no volume behind.
func planImplicitVolumes(
	ctx context.Context,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	refs *ownershipRequestReferences,
	opts Options,
	versionPrefix string,
) (*implicitVolumePlan, error) {
	if !opts.implicitVolumesOn() || refs == nil || refs.denyReason != "" {
		return nil, nil
	}
	cands, libpod := refs.implicitCandidates()
	if cands == nil {
		return nil, nil
	}
	plan := &implicitVolumePlan{libpod: libpod, versionPrefix: versionPrefix, opts: opts, inspect: inspectResource}
	for _, name := range cands.names {
		if !implicitVolumeNamePattern.MatchString(name) {
			continue
		}
		if _, skip := cands.noCreate[name]; skip {
			continue
		}
		_, found, err := inspectResource(withLocalVolumeOnly(ctx), dockerresource.KindVolume, name)
		if err != nil {
			return nil, err
		}
		if found {
			continue
		}
		if !opts.implicitVolumeNameAllowed(name) {
			// Not on the allowlist: leave the name in the references so the
			// authorization pass refuses it as the missing volume it is,
			// the same answer implicit_volumes: deny gives. Nothing is created.
			continue
		}
		if reason := cands.refusalFor(name); reason != "" {
			refs.denyReason = reason
			return nil, nil
		}
		plan.create = append(plan.create, plannedVolume{name: name, labels: cands.labels[name]})
	}
	if len(plan.create) == 0 {
		return nil, nil
	}
	planned := make(map[string]struct{}, len(plan.create))
	for _, v := range plan.create {
		planned[v.name] = struct{}{}
	}
	isPlanned := func(ref embeddedOwnershipReference) bool {
		if ref.kind != dockerresource.KindVolume {
			return false
		}
		_, ok := planned[ref.identifier]
		return ok
	}
	refs.embeddedResources = slices.DeleteFunc(slices.Clone(refs.embeddedResources), isPlanned)
	if refs.libpodCreate != nil {
		lc := *refs.libpodCreate
		lc.resources = slices.DeleteFunc(slices.Clone(lc.resources), isPlanned)
		refs.libpodCreate = &lc
	}
	return plan, nil
}

// apply creates the planned volumes through the upstream, each stamped with
// the owner label, and reads the label back from the create response. A
// create over a name that exists answers with the stored volume on Docker, so
// a same-named volume another client made between the plan's inspect and this
// create comes back with its own labels, and one that isn't this owner's is
// refused. Podman's native create answers an existing name with an error
// instead, so a failed create re-inspects the volume and accepts it only if it
// carries this owner's label. The answer, or that inspect, is the authority,
// not the plan's earlier look. The name locks keep a create that goes through
// this proxy out of that window.
//
// There is no rollback. A success response can't prove this call made the
// volume, so deleting on a later failure could delete someone else's. Volumes
// created for a batch that then fails stay, owned and empty, and the next
// create naming them uses them.
//
// It returns a refusal reason, or an error when a create couldn't be made or
// read.
func (p *implicitVolumePlan) apply(ctx context.Context) (string, error) {
	for _, v := range p.create {
		labels := maps.Clone(v.labels)
		if labels == nil {
			labels = map[string]string{}
		}
		labels[p.opts.LabelKey] = p.opts.Owner
		stored, err := p.opts.createVolume(ctx, p.libpod, p.versionPrefix, v.name, labels)
		if err != nil {
			existing, found, inspectErr := p.inspect(withLocalVolumeOnly(ctx), dockerresource.KindVolume, v.name)
			if inspectErr != nil || !found {
				return "", err
			}
			stored = existing
		}
		if value, ok := stored[p.opts.LabelKey]; !ok || value != p.opts.Owner {
			reason := fmt.Sprintf("owner policy denied access to volume %q referenced by %s", v.name, implicitVolumeSource)
			if p.libpod {
				// The prefix the route wrapper puts on every libpod refusal.
				reason = "libpod " + reason
			}
			return reason, nil
		}
	}
	return "", nil
}

// volumePlanState is where a pending plan stands. It only moves from pending
// to one of the other two, once.
type volumePlanState int

const (
	volumePlanPending volumePlanState = iota
	volumePlanSucceeded
	volumePlanFailed
)

// pendingVolumeCreates is a plan waiting on the request context for the last
// handler before the proxy. It records its outcome, not just that it ran: a
// plan that failed stays failed, so a repeated run refuses again instead of
// letting the request through.
type pendingVolumeCreates struct {
	plan   *implicitVolumePlan
	logger *slog.Logger

	mu    sync.Mutex
	state volumePlanState
}

// succeeded reports whether the plan ran and the request may be forwarded.
func (p *pendingVolumeCreates) succeeded() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state == volumePlanSucceeded
}

type pendingVolumeCreatesKey struct{}

func withPendingVolumeCreates(ctx context.Context, p *pendingVolumeCreates) context.Context {
	return context.WithValue(ctx, pendingVolumeCreatesKey{}, p)
}

func pendingVolumeCreatesFrom(ctx context.Context) *pendingVolumeCreates {
	p, _ := ctx.Value(pendingVolumeCreatesKey{}).(*pendingVolumeCreates)
	return p
}

// VolumeCreateExecutor is the terminal handler of the serve chain: it wraps
// the reverse proxy, so it runs after every middleware and guard.
//
// The ownership middleware, when it holds an executor in Options, leaves its
// implicit volume creates on the request instead of making them. Wrap makes
// them at the last moment, so a guard between ownership and the proxy that
// refuses the request leaves nothing behind. A guard that returns early, or
// panics, never reaches the executor: the plan is not run and nothing is
// forwarded, which is the point.
//
// Wrap also takes the volume locks for volume deletes and prunes, for every
// request whatever the ownership settings, since the volumes an implicit
// create makes can be removed by any client of the instance.
type VolumeCreateExecutor struct {
	locks     *KeyedLocks
	installed atomic.Bool
}

// NewVolumeCreateExecutor returns an executor whose delete and prune locks
// come from locks, which has to be the same set the ownership middlewares
// hold. That set is the process's, shared across config reloads.
func NewVolumeCreateExecutor(locks *KeyedLocks) *VolumeCreateExecutor {
	return &VolumeCreateExecutor{locks: locks}
}

// Wrap installs the executor in front of next. An ownership middleware built
// with an executor that was never wrapped refuses a request that has volumes
// to create, rather than forwarding it without them.
func (e *VolumeCreateExecutor) Wrap(next http.Handler) http.Handler {
	e.installed.Store(true)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, ok := e.lockVolumeWrite(w, r)
		if !ok {
			return
		}
		defer release()
		if !recheckVolumeWrite(w, r) {
			return
		}
		if p := pendingVolumeCreatesFrom(r.Context()); p != nil {
			if !p.run(w, r) {
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RequireVolumePlansExecuted goes directly around the handler that hands a
// request to the reverse proxy, the one point every forwarded request passes
// through, whatever the chain in front of it looks like. A request that
// arrives with an implicit volume plan that is still pending or that failed is
// refused with a 500: the executor never ran it, or it ran and refused, and
// forwarding would let the daemon create the volume unowned. A request with no
// plan, or whose plan succeeded, goes on.
func RequireVolumePlansExecuted(next http.Handler) http.Handler {
	return requireVolumePlansExecuted(next)
}

func requireVolumePlansExecuted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := pendingVolumeCreatesFrom(r.Context()); p != nil && !p.succeeded() {
			refuseMissingVolumeExecutor(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// lockVolumeWrite takes the lock a volume delete, update or prune needs: the
// name for DELETE /volumes/{name}, DELETE /libpod/volumes/{name} and
// PUT /volumes/{name}, the volume write
// key for POST /volumes/prune and POST /libpod/volumes/prune. Every other
// request takes nothing, and nothing else in the chain takes locks for these
// routes, so no request holds one set while waiting for another.
func (e *VolumeCreateExecutor) lockVolumeWrite(w http.ResponseWriter, r *http.Request) (func(), bool) {
	if e.locks == nil {
		return noRelease, true
	}
	normPath := filter.NormalizePath(r.URL.Path)
	refs := &ownershipRequestReferences{}
	switch {
	case r.Method == http.MethodDelete:
		if id, ok := volumeIdentifier(r.Method, normPath); ok {
			refs.addLockName(dockerresource.KindVolume, id)
		} else if id, ok := libpodIdentifierOf(route.KindVolume, r.Method, normPath); ok {
			refs.addLockName(dockerresource.KindVolume, id)
		}
	case r.Method == http.MethodPut:
		if id, ok := volumeIdentifier(r.Method, normPath); ok {
			refs.addLockName(dockerresource.KindVolume, id)
		}
	case r.Method == http.MethodPost && filter.IsPodmanVolumePrunePath(normPath):
		refs.addLockName(dockerresource.KindVolume, volumeWriteSentinel)
	}
	return acquireCreateLocks(w, r, Options{Locks: e.locks}, refs)
}

func refuseMissingVolumeExecutor(w http.ResponseWriter, r *http.Request) {
	const message = "owner policy could not create the volumes this request needs"
	logging.SetDeniedWithCode(w, r, reasonCodeOwnerVolumeExecutorMissing, message, nil)
	_ = httpjson.Write(w, http.StatusInternalServerError, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
}

// run creates the planned volumes, once, and answers for the request when it
// can't be completed. It reports whether the request may go on. A later call
// for the same plan, as a doubled wrapper would make, creates nothing and
// returns the first call's result, so a plan that failed refuses again. The
// first call has already written the refusal, so a repeat writes nothing.
func (p *pendingVolumeCreates) run(w http.ResponseWriter, r *http.Request) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != volumePlanPending {
		return p.state == volumePlanSucceeded
	}
	p.state = volumePlanFailed
	reason, err := p.plan.apply(r.Context())
	if err != nil {
		p.logger.ErrorContext(r.Context(), "owner implicit volume create failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyLookupFailed, "owner policy lookup failed", nil)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "owner policy lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return false
	}
	if reason == "" {
		p.state = volumePlanSucceeded
		return true
	}
	if logging.MetaForRequest(w, r).AllowsPassThrough() {
		// Warn and audit rollouts forward what enforce would refuse.
		logging.SetWouldDenyWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
		p.state = volumePlanSucceeded
		return true
	}
	logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
	_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: reason, ReasonCode: logging.ReasonCodeForRequest(w, r)})
	return false
}

// createVolume makes one named volume with labels through the upstream's
// volume create, on the Docker-compatible route or the libpod one, at the API
// version the client's request used, and returns the labels of the volume the
// answer describes. Neither the driver nor any driver options are sent: the
// daemon's default local volume is the only kind the proxy creates on its own.
func (u upstreamInspector) createVolume(ctx context.Context, libpod bool, versionPrefix, name string, labels map[string]string) (map[string]string, error) {
	body, err := json.Marshal(map[string]any{"Name": name, "Labels": labels})
	if err != nil {
		return nil, fmt.Errorf("encode volume create %q: %w", name, err)
	}
	target := "http://docker" + versionPrefix + "/volumes/create"
	if libpod {
		target = "http://docker" + versionPrefix + libpodVolumeCreatePath
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body)) // #nosec G704 -- fixed engine route and a validated version prefix, the name is the request body.
	if err != nil {
		return nil, fmt.Errorf("build volume create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.client.Do(req) // #nosec G704 -- the inspector client targets the local container-engine socket, not the URL host.
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("create volume %q: upstream returned %s", name, resp.Status)
	}
	raw, err := httpjson.ReadResponseBody(resp, min(filter.ResponseBodyLimit(), maxOwnershipBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("create volume %q: %w", name, err)
	}
	var volume struct {
		Labels map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(raw, &volume); err != nil {
		return nil, fmt.Errorf("decode volume create %q: %w", name, err)
	}
	if volume.Labels == nil {
		volume.Labels = map[string]string{}
	}
	return volume.Labels, nil
}
