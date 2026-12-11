package ownership

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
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

func (c *implicitVolumeCandidates) add(name string, labels map[string]string, refuse string) {
	if name == "" {
		return
	}
	if _, dup := c.seen[name]; !dup {
		if c.full() {
			return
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
}

func (c *implicitVolumeCandidates) markNoCreate(name string) {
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
				c.add(source, nil, "")
				if bindModeNoCreate(rest) {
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
	if len(c.names) == 0 {
		return nil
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

// volumeWriteSentinel is the lock name a volume prune and every implicit
// create share. A prune can't name the volumes it removes, so it takes this
// one key, and so does each request that may create a volume, which keeps a
// prune from removing a volume created for a container create that hasn't
// been forwarded yet. It can't collide with a volume name: "*" fails the name
// grammar.
const volumeWriteSentinel = "*"

// withVolumeLocks adds the volume names the request creates or removes to its
// create locks, and returns the references to lock (a request with none
// gets a new set, so a delete or prune carries its lock).
//
//   - An implicit-create candidate takes its own name and the sentinel.
//   - DELETE /volumes/{name} and DELETE /libpod/volumes/{name} take the
//     name, so a delete can't remove a volume between its creation and the
//     container create that uses it.
//   - POST /volumes/prune and /libpod/volumes/prune take the sentinel.
//
// Only an instance that creates implicit volumes does any of this.
func (refs *ownershipRequestReferences) withVolumeLocks(opts Options, method, normPath string) *ownershipRequestReferences {
	if opts.implicitVolumesOn() {
		if c, _ := refs.implicitCandidates(); c != nil {
			added := false
			for _, name := range c.names {
				if implicitVolumeNamePattern.MatchString(name) {
					refs.addLockName(dockerresource.KindVolume, name)
					added = true
				}
			}
			if added {
				refs.addLockName(dockerresource.KindVolume, volumeWriteSentinel)
			}
		}
	}
	if !opts.VolumeWriteLocks {
		return refs
	}
	var name string
	prune := false
	switch {
	case method == http.MethodDelete:
		if id, ok := volumeIdentifier(method, normPath); ok {
			name = id
		} else if id, ok := libpodVolumeIdentifier(method, normPath); ok {
			name = id
		}
	case method == http.MethodPost && (normPath == "/volumes/prune" || normPath == libpodPrefix+"volumes/prune"):
		prune = true
	}
	if name == "" && !prune {
		return refs
	}
	if refs == nil {
		refs = &ownershipRequestReferences{}
	}
	if prune {
		refs.addLockName(dockerresource.KindVolume, volumeWriteSentinel)
	} else {
		refs.addLockName(dockerresource.KindVolume, name)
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
		_, found, err := inspectResource(ctx, dockerresource.KindVolume, name)
		if err != nil {
			return nil, err
		}
		if found {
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

// rollbackTimeout bounds the cleanup deletes after a failed batch.
const rollbackTimeout = 5 * time.Second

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
// When a later volume in the batch can't be created, the ones this call made
// are deleted again, best effort: they are fresh, owned, and still under the
// name locks. A volume that came back already existing is never deleted.
//
// It returns a refusal reason, or an error when a create couldn't be made or
// read.
func (p *implicitVolumePlan) apply(ctx context.Context) (string, error) {
	var made []string
	rollback := func() {
		if len(made) == 0 || p.opts.deleteVolume == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		for i := len(made) - 1; i >= 0; i-- {
			_ = p.opts.deleteVolume(cleanup, p.libpod, p.versionPrefix, made[i])
		}
	}
	for _, v := range p.create {
		labels := maps.Clone(v.labels)
		if labels == nil {
			labels = map[string]string{}
		}
		labels[p.opts.LabelKey] = p.opts.Owner
		stored, err := p.opts.createVolume(ctx, p.libpod, p.versionPrefix, v.name, labels)
		fresh := err == nil
		if err != nil {
			existing, found, inspectErr := p.inspect(ctx, dockerresource.KindVolume, v.name)
			if inspectErr != nil || !found {
				rollback()
				return "", err
			}
			stored = existing
		}
		if value, ok := stored[p.opts.LabelKey]; !ok || value != p.opts.Owner {
			rollback()
			reason := fmt.Sprintf("owner policy denied access to volume %q referenced by %s", v.name, implicitVolumeSource)
			if p.libpod {
				// The prefix the route wrapper puts on every libpod refusal.
				reason = "libpod " + reason
			}
			return reason, nil
		}
		if fresh {
			made = append(made, v.name)
		}
	}
	return "", nil
}

// pendingVolumeCreates is a plan waiting on the request context for the last
// handler before the proxy.
type pendingVolumeCreates struct {
	plan   *implicitVolumePlan
	logger *slog.Logger
}

type pendingVolumeCreatesKey struct{}

func withPendingVolumeCreates(ctx context.Context, p *pendingVolumeCreates) context.Context {
	return context.WithValue(ctx, pendingVolumeCreatesKey{}, p)
}

// ExecutePendingVolumeCreates is the handler that goes directly in front of
// the reverse proxy. The ownership middleware, when it defers volume creates
// (Options.DeferVolumeCreates), leaves its plan on the request, and this
// creates those volumes at the last moment, so a guard between ownership and
// the proxy that refuses the request leaves nothing behind. The ownership
// middleware's name locks are still held while this runs.
func ExecutePendingVolumeCreates(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := r.Context().Value(pendingVolumeCreatesKey{}).(*pendingVolumeCreates); ok && p != nil {
			if !p.run(w, r) {
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// run creates the planned volumes and answers for the request when it can't be
// completed. It reports whether the request may go on.
func (p *pendingVolumeCreates) run(w http.ResponseWriter, r *http.Request) bool {
	reason, err := p.plan.apply(r.Context())
	if err != nil {
		p.logger.ErrorContext(r.Context(), "owner implicit volume create failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyLookupFailed, "owner policy lookup failed", nil)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "owner policy lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return false
	}
	if reason == "" {
		return true
	}
	if logging.MetaForRequest(w, r).AllowsPassThrough() {
		logging.SetWouldDenyWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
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

// deleteVolume removes one named volume. A volume already gone is success.
func (u upstreamInspector) deleteVolume(ctx context.Context, libpod bool, versionPrefix, name string) error {
	target := "http://docker" + versionPrefix + "/volumes/" + name
	if libpod {
		target = "http://docker" + versionPrefix + libpodPrefix + "volumes/" + name
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil) // #nosec G704 -- fixed engine route, the name passed the volume name grammar.
	if err != nil {
		return fmt.Errorf("build volume delete request: %w", err)
	}
	resp, err := u.client.Do(req) // #nosec G704 -- the inspector client targets the local container-engine socket, not the URL host.
	if err != nil {
		return err
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return fmt.Errorf("delete volume %q: upstream returned %s", name, resp.Status)
}
