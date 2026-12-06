package filter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
)

// Mount propagation modes, as dockerd spells them.
const (
	propagationPrivate  = "private"
	propagationRPrivate = "rprivate"
	propagationRSlave   = "rslave"
)

// bindPropagationModes are the values allowed_bind_propagation accepts: the six
// modes dockerd takes on a bind (moby api/types/mount Propagation).
var bindPropagationModes = []string{"private", "rprivate", "shared", "rshared", "slave", "rslave"}

// knownPropagationTokens are the mount options that set a propagation mode. A
// Podman upstream also takes unbindable and runbindable, which
// allowed_bind_propagation can't list, so a policy that is set refuses them.
var knownPropagationTokens = append(slices.Clone(bindPropagationModes), "unbindable", "runbindable")

// BindPropagationModes returns the values allowed_bind_propagation may list.
func BindPropagationModes() []string {
	return slices.Clone(bindPropagationModes)
}

// DaemonRootDirFunc returns the upstream daemon's DockerRootDir from GET /info.
// The serve layer supplies it; it must be safe for concurrent use.
type DaemonRootDirFunc func(context.Context) (string, error)

// errDaemonRootUnknown is returned when a bind's propagation depends on the
// daemon root and nothing can supply it.
var errDaemonRootUnknown = errors.New("no daemon root lookup is configured")

// bindPropagationPolicy is the opt-in allowed_bind_propagation gate shared by
// compat container create, libpod container create and swarm service
// create/update. It is off, and checks nothing, until the list is non-empty.
// While it is on, every bind's effective propagation must be listed: the mode
// the request names, or the one the daemon picks when it names none.
//
// dockerd picks rprivate for a bind that names no propagation, except for a
// bind whose source is within its data root (or is an ancestor of it), which
// gets rslave (moby 28.5.1 daemon/volumes_linux.go validateBindDaemonRoot,
// applied to both forms in daemon/volumes.go registerMountPoints). That check
// is a plain string prefix, in both directions, on the source exactly as sent
// (not cleaned), and is reproduced as such. Podman has no such rule and always
// picks rprivate.
type bindPropagationPolicy struct {
	allowed    []string
	daemonRoot DaemonRootDirFunc
}

func newBindPropagationPolicy(allowed []string, daemonRoot DaemonRootDirFunc) bindPropagationPolicy {
	p := bindPropagationPolicy{daemonRoot: daemonRoot}
	for _, mode := range allowed {
		mode = strings.ToLower(strings.TrimSpace(mode))
		if mode == "" || slices.Contains(p.allowed, mode) {
			continue
		}
		p.allowed = append(p.allowed, mode)
	}
	return p
}

func (p bindPropagationPolicy) enabled() bool {
	return len(p.allowed) > 0
}

// propagationTokens returns the options in opts that set a propagation mode,
// lowered. Docker and Podman read them in lower case; lowering here means an
// upper-case spelling is judged rather than skipped.
func propagationTokens(opts []string) []string {
	var tokens []string
	for _, opt := range opts {
		if token := strings.ToLower(strings.TrimSpace(opt)); slices.Contains(knownPropagationTokens, token) {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// bindPropagationCheck evaluates one request's binds. It looks the daemon root
// up at most once, and only when a bind's verdict depends on it.
type bindPropagationCheck struct {
	policy  bindPropagationPolicy
	ctx     context.Context
	subject string
	// podman selects Podman's default (always rprivate) over dockerd's.
	podman bool

	root       string
	rootErr    error
	rootLoaded bool
}

func (p bindPropagationPolicy) check(ctx context.Context, subject string, podman bool) *bindPropagationCheck {
	return &bindPropagationCheck{policy: p, ctx: ctx, subject: subject, podman: podman}
}

// explicit checks the propagation modes a mount names. what describes the
// mount in a refusal.
func (c *bindPropagationCheck) explicit(what string, modes []string) string {
	for _, mode := range modes {
		mode = strings.ToLower(strings.TrimSpace(mode))
		if !slices.Contains(c.policy.allowed, mode) {
			return fmt.Sprintf("%s denied: %s propagation %q is not allowed (see allowed_bind_propagation)", c.subject, what, mode)
		}
	}
	return ""
}

// implicit checks a bind of rawSource that names no propagation, against the
// mode (or modes) the daemon will pick for it. rawSource must be absolute.
func (c *bindPropagationCheck) implicit(rawSource string) (string, error) {
	rprivate := slices.Contains(c.policy.allowed, propagationRPrivate)
	rslave := slices.Contains(c.policy.allowed, propagationRSlave)
	if rprivate && rslave {
		return "", nil
	}
	if c.podman {
		return c.podmanDefault(rawSource, nil), nil
	}
	if !rprivate && !rslave {
		return fmt.Sprintf("%s denied: bind mount source %q sets no propagation, which defaults to rprivate or rslave (see allowed_bind_propagation)", c.subject, rawSource), nil
	}
	root, err := c.daemonRootDir()
	if err != nil {
		return "", err
	}
	within := withinDaemonRoot(rawSource, root)
	switch {
	case within && !rslave:
		return fmt.Sprintf("%s denied: bind mount source %q is within the daemon root and sets no propagation, which the daemon makes rslave (see allowed_bind_propagation)", c.subject, rawSource), nil
	case !within && !rprivate:
		return fmt.Sprintf("%s denied: bind mount source %q sets no propagation, which defaults to rprivate (see allowed_bind_propagation)", c.subject, rawSource), nil
	}
	return "", nil
}

// podmanDefault checks a bind that names no propagation against the mode
// Podman will pick for it. Podman's default is rprivate, except that a plain
// non-recursive bind (the mount carries the `bind` option without `rbind`)
// comes out private — Podman's processOptionsInternal sets recursiveBind=false
// and the default propagation follows it. opts is the mount's option list
// (nil for the Docker-compat path, where the recursive default always applies).
func (c *bindPropagationCheck) podmanDefault(rawSource string, opts []string) string {
	mode := propagationRPrivate
	if slices.Contains(opts, "bind") && !slices.Contains(opts, "rbind") {
		mode = propagationPrivate
	}
	if slices.Contains(c.policy.allowed, mode) {
		return ""
	}
	return fmt.Sprintf("%s denied: bind mount source %q sets no propagation, which defaults to %s (see allowed_bind_propagation)", c.subject, rawSource, mode)
}

func (c *bindPropagationCheck) daemonRootDir() (string, error) {
	if !c.rootLoaded {
		c.rootLoaded = true
		if c.policy.daemonRoot == nil {
			c.rootErr = errDaemonRootUnknown
		} else {
			c.root, c.rootErr = c.policy.daemonRoot(c.ctx)
			if c.rootErr == nil && !strings.HasPrefix(c.root, "/") {
				c.rootErr = fmt.Errorf("daemon root %q is not an absolute path", c.root)
			}
		}
	}
	return c.root, c.rootErr
}

// withinDaemonRoot is dockerd's test for a bind source the daemon root
// propagation rule applies to: either path is a string prefix of the other.
func withinDaemonRoot(source, root string) bool {
	return strings.HasPrefix(source, root) || strings.HasPrefix(root, source)
}

// bindPropagationLookupFailure is the fail-closed answer when the daemon root
// a verdict depends on could not be read. It is a 502, like the other gates
// that need a daemon lookup.
func bindPropagationLookupFailure(logger *slog.Logger, r *http.Request, subject string, err error) error {
	logRequestError(logger, r, slog.LevelWarn, "could not read the daemon root for allowed_bind_propagation; denying", err)
	return newRequestRejectionErrorWithCode(http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
		fmt.Sprintf("%s denied: could not read the daemon root to decide a bind's propagation (see allowed_bind_propagation)", subject))
}

// bindSpec checks one "source:destination[:options]" spec, as HostConfig.Binds
// carries it. Options are split on "," and ":" like denyBindSpecReason splits
// them. A named-volume source has no host path and no default to check, but an
// explicit propagation on it is still held to the list.
func (c *bindPropagationCheck) bindSpec(bind string) (string, error) {
	parts := strings.SplitN(bind, ":", 3)
	if len(parts) < 2 {
		return "", nil
	}
	if len(parts) == 3 {
		opts := strings.FieldsFunc(parts[2], func(r rune) bool { return r == ',' || r == ':' })
		if tokens := propagationTokens(opts); len(tokens) > 0 {
			return c.explicit(fmt.Sprintf("bind mount %q", parts[0]), tokens), nil
		}
	}
	if !strings.HasPrefix(parts[0], "/") {
		return "", nil
	}
	return c.implicit(parts[0])
}

// denyBindPropagationReason applies allowed_bind_propagation to
// HostConfig.Binds and HostConfig.Mounts, and, on an upstream not known to be
// dockerd, to the Config.Volumes keys a Podman upstream reads as binds (see
// denyVolumeSpecReason). The error is set only when the daemon root could not
// be read.
func (p containerCreatePolicy) denyBindPropagationReason(ctx context.Context, req *containerCreateRequest) (string, error) {
	if !p.bindPropagation.enabled() {
		return "", nil
	}
	c := p.bindPropagation.check(ctx, "container create", p.podmanUpstream)
	specs := slices.Clone(req.HostConfig.Binds)
	if !p.dockerUpstream {
		var keys []string
		for spec := range req.Volumes {
			if strings.Contains(spec, ":/") {
				keys = append(keys, spec)
			}
		}
		slices.Sort(keys)
		specs = append(specs, keys...)
	}
	for _, spec := range specs {
		if reason, err := c.bindSpec(spec); reason != "" || err != nil {
			return reason, err
		}
	}
	for _, mount := range req.HostConfig.Mounts {
		if mount.BindOptions != nil && mount.BindOptions.Propagation != "" {
			if reason := c.explicit(fmt.Sprintf("mount %q", mount.Source), []string{mount.BindOptions.Propagation}); reason != "" {
				return reason, nil
			}
			continue
		}
		if !strings.EqualFold(mount.Type, "bind") {
			continue
		}
		if reason, err := c.implicit(mount.Source); reason != "" || err != nil {
			return reason, err
		}
	}
	return "", nil
}

// denyBindPropagationReason applies allowed_bind_propagation to a native
// create: the propagation options of mounts[] and volumes[] entries,
// rootfs_propagation, and Podman's rprivate default for a bind that names
// none. Nothing here needs the daemon root.
func (p libpodContainerCreatePolicy) denyBindPropagationReason(ctx context.Context, req libpodContainerCreateRequest) string {
	if !p.bindPropagation.enabled() {
		return ""
	}
	c := p.bindPropagation.check(ctx, "libpod container create", true)
	if req.RootfsPropagation != "" {
		if reason := c.explicit("rootfs", []string{req.RootfsPropagation}); reason != "" {
			return reason
		}
	}
	for _, mount := range req.Mounts {
		if tokens := propagationTokens(mount.Options); len(tokens) > 0 {
			if reason := c.explicit(fmt.Sprintf("mount %q", mount.Source), tokens); reason != "" {
				return reason
			}
			continue
		}
		if strings.EqualFold(mount.Type, "bind") || slices.Contains(mount.Options, "bind") || slices.Contains(mount.Options, "rbind") {
			if reason := c.podmanDefault(mount.Source, mount.Options); reason != "" {
				return reason
			}
		}
	}
	for _, volume := range req.Volumes {
		if reason := c.explicit(fmt.Sprintf("volume %q", volume.Name), propagationTokens(volume.Options)); reason != "" {
			return reason
		}
	}
	return ""
}

// denyBindPropagationReason applies allowed_bind_propagation to a service's
// ContainerSpec.Mounts. A mount SwarmKit treats as a bind (serviceMountIsBind)
// and that names no propagation is held to dockerd's default.
func (p servicePolicy) denyBindPropagationReason(ctx context.Context, mounts []serviceMount) (string, error) {
	if !p.bindPropagation.enabled() {
		return "", nil
	}
	c := p.bindPropagation.check(ctx, "service", false)
	for _, mount := range mounts {
		if mount.BindOptions != nil && mount.BindOptions.Propagation != "" {
			if reason := c.explicit(fmt.Sprintf("mount %q", mount.Source), []string{mount.BindOptions.Propagation}); reason != "" {
				return reason, nil
			}
			continue
		}
		if !serviceMountIsBind(mount.Type) {
			continue
		}
		if reason, err := c.implicit(mount.Source); reason != "" || err != nil {
			return reason, err
		}
	}
	return "", nil
}
