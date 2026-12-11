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
	// names are the distinct volume names, in first-seen order, spelled as
	// the embedded references carry them (the compat collector trims, libpod
	// doesn't), so a name here is always the identifier of a reference.
	names []string
	// labels are the labels a Mounts[].VolumeOptions.Labels entry asked for.
	labels map[string]map[string]string
	// refuse maps a name to why the proxy won't create it: its mount carries
	// a driver or driver options.
	refuse map[string]string
	// volumeDriverRefusal is set when HostConfig.VolumeDriver names a driver
	// other than local. Docker applies it to every volume the create makes.
	volumeDriverRefusal bool
}

func (c *implicitVolumeCandidates) add(name string, labels map[string]string, refuse string) {
	if name == "" {
		return
	}
	if !slices.Contains(c.names, name) {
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
				source, _, ok := strings.Cut(bind, ":")
				source = strings.TrimSpace(source)
				if !ok || source == "" || strings.HasPrefix(source, "/") {
					continue
				}
				c.add(source, nil, "")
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
					name := strings.TrimSpace(source)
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

// addLockNames holds the candidate names under the same keyed lock a volume
// create takes, so the proxy's own create and another client's create of the
// name run one at a time.
func (c *implicitVolumeCandidates) addLockNames(refs *ownershipRequestReferences) {
	for _, name := range c.names {
		if implicitVolumeNamePattern.MatchString(name) {
			refs.addLockName(dockerresource.KindVolume, name)
		}
	}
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

// lockImplicitVolumes adds the candidate volume names to the request's create
// locks when implicit creation is on, before the locks are taken.
func (refs *ownershipRequestReferences) lockImplicitVolumes(opts Options) {
	if !opts.implicitVolumesOn() {
		return
	}
	if c, _ := refs.implicitCandidates(); c != nil {
		c.addLockNames(refs)
	}
}

func (o Options) implicitVolumesOn() bool {
	return o.ImplicitVolumes == ImplicitVolumesCreate && o.createVolume != nil && !o.AllOwners
}

type plannedVolume struct {
	name   string
	labels map[string]string
}

// implicitVolumePlan is the volumes a request will have created once it is
// authorized.
type implicitVolumePlan struct {
	libpod bool
	create []plannedVolume
}

// planImplicitVolumes finds which candidate volumes don't exist. It returns
// nil when implicit creation is off or nothing is missing.
//
// A missing volume is taken out of the references the authorization pass
// resolves, because it can't resolve yet and the plan covers it: it gets
// created, stamped, and the response read back before the request is
// forwarded (see apply). A volume that exists stays in the references, so an
// existing foreign or unowned volume is denied exactly as it is without this
// setting. A missing volume the proxy won't create (a driver or driver options
// on its mount) sets refs.denyReason, which refuses the request as a 403.
//
// Nothing is created here. A request the authorization pass refuses for any
// other reason leaves no volume behind.
func planImplicitVolumes(
	ctx context.Context,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	refs *ownershipRequestReferences,
	opts Options,
) (*implicitVolumePlan, error) {
	if !opts.implicitVolumesOn() || refs == nil || refs.denyReason != "" {
		return nil, nil
	}
	cands, libpod := refs.implicitCandidates()
	if cands == nil {
		return nil, nil
	}
	plan := &implicitVolumePlan{libpod: libpod}
	for _, name := range cands.names {
		if !implicitVolumeNamePattern.MatchString(name) {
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

// apply creates the planned volumes through the upstream, each stamped with
// the owner label, and reads the label back from the create response. A
// create over a name that exists answers with the stored volume on both
// engines, so a same-named volume another client made between the plan's
// inspect and this create comes back with its own labels, and one that isn't
// this owner's is refused. The response is the authority, not a second
// inspect: it describes the volume the create acted on. The name locks keep a
// create that goes through this proxy out of that window; a client on the
// upstream socket directly is why the response is still read.
//
// It returns a refusal reason, or an error when the create couldn't be made
// or read.
func (p *implicitVolumePlan) apply(ctx context.Context, opts Options) (string, error) {
	for _, v := range p.create {
		labels := maps.Clone(v.labels)
		if labels == nil {
			labels = map[string]string{}
		}
		labels[opts.LabelKey] = opts.Owner
		stored, err := opts.createVolume(ctx, p.libpod, v.name, labels)
		if err != nil {
			return "", err
		}
		if value, ok := stored[opts.LabelKey]; !ok || value != opts.Owner {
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

// createImplicitVolumes runs the plan for an authorized request and answers
// for it when it can't be completed. It reports whether the request may go on.
func createImplicitVolumes(logger *slog.Logger, w http.ResponseWriter, r *http.Request, plan *implicitVolumePlan, opts Options) bool {
	if plan == nil {
		return true
	}
	reason, err := plan.apply(r.Context(), opts)
	if err != nil {
		logger.ErrorContext(r.Context(), "owner implicit volume create failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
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
// volume create, on the Docker-compatible route or the libpod one, and returns
// the labels of the volume the answer describes. Neither the driver nor any
// driver options are sent: the daemon's default local volume is the only kind
// the proxy creates on its own.
func (u upstreamInspector) createVolume(ctx context.Context, libpod bool, name string, labels map[string]string) (map[string]string, error) {
	body, err := json.Marshal(map[string]any{"Name": name, "Labels": labels})
	if err != nil {
		return nil, fmt.Errorf("encode volume create %q: %w", name, err)
	}
	target := "http://docker/volumes/create"
	if libpod {
		target = "http://docker" + libpodVolumeCreatePath
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body)) // #nosec G704 -- fixed engine route, the name is the request body.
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
