package filter

import (
	"log/slog"
	"net/http"
	"reflect"
	"strings"
)

// libpod_container_create_unknown_fields.go is unknown_fields for
// POST /libpod/containers/create. It uses the walker, the zero-value rule, the
// warn line and the refusal of container_create_unknown_fields.go with a known
// set of its own: the SpecGenerator is snake_case and flat, and none of the
// Docker names mean anything on it.
//
// Case is folded with canonicalFoldKey, as on the Docker route. Podman decodes
// the body with json-iterator's standard-library-compatible config, which
// binds a key to a field the way encoding/json does (case-insensitively, with
// Unicode folding), and the inspector decodes the same body with encoding/json,
// so one fold serves both and the divergent-key guard in readBoundedBody has
// already refused the spellings the two decoders could read differently.

// libpodContainerCreateSchema is the root schema. The root set is the pinned
// SpecGenerator field list plus the json tags of libpodContainerCreateRequest,
// so a field a gate already reads can't be reported as unknown by a stale
// list. The nested sets are the objects the inspector or Podman treat as
// structured, at Podman v6.2.0:
//
//   - mounts[]: runtime-spec Mount (v1.3.0).
//   - volumes[]: specgen.NamedVolume, which has no json tags, so the names are
//     the Go ones.
//   - devices[] and host_device_list[]: runtime-spec LinuxDevice.
//   - healthconfig and startupHealthConfig: manifest.Schema2HealthConfig, plus
//     Successes on define.StartupHealthCheck. Neither has json names.
//   - log_configuration: specgen.LogConfig.
//   - idmappings: storage types.IDMappingOptions, with idtools.IDMap entries
//     and AutoUserNsOptions.
//   - resource_limits, overlay_volumes[], portmappings[] and the other objects
//     listed in libpod_container_create_nested_fields.go.
var libpodContainerCreateSchema = buildLibpodContainerCreateSchema()

func buildLibpodContainerCreateSchema() *containerCreateSchema {
	root := newContainerCreateSchema(libpodContainerCreateKnownRootFields())

	idMapping := func() *containerCreateSchema {
		return namedSchema(reflect.TypeFor[libpodIDMap](), "container_id", "host_id", "size")
	}
	idmappings := namedSchema(reflect.TypeFor[libpodIDMappings](),
		"HostUIDMapping", "HostGIDMapping", "UIDMap", "GIDMap", "AutoUserNs", "AutoUserNsOpts")
	idmappings.array("UIDMap", idMapping())
	idmappings.array("GIDMap", idMapping())
	autoOpts := newContainerCreateSchema(foldedNames("Size", "InitialSize", "PasswdFile", "GroupFile", "AdditionalUIDMappings", "AdditionalGIDMappings"))
	autoOpts.array("AdditionalUIDMappings", idMapping())
	autoOpts.array("AdditionalGIDMappings", idMapping())
	idmappings.object("AutoUserNsOpts", autoOpts)
	root.object("idmappings", idmappings)

	mount := namedSchema(reflect.TypeFor[libpodMount](), "destination", "type", "source", "options", "uidMappings", "gidMappings")
	mountIDMapping := func() *containerCreateSchema {
		return newContainerCreateSchema(foldedNames("containerID", "hostID", "size"))
	}
	mount.array("uidMappings", mountIDMapping())
	mount.array("gidMappings", mountIDMapping())
	root.array("mounts", mount)

	root.array("volumes", namedSchema(reflect.TypeFor[libpodVolume](), "Name", "Dest", "Options", "IsAnonymous", "SubPath"))

	device := func() *containerCreateSchema {
		return namedSchema(reflect.TypeFor[libpodDevice](), "path", "type", "major", "minor", "fileMode", "uid", "gid")
	}
	root.array("devices", device())
	root.array("host_device_list", device())

	health := []string{"Test", "StartPeriod", "StartInterval", "Interval", "Timeout", "Retries"}
	root.object("healthconfig", namedSchema(reflect.TypeFor[libpodHealthConfig](), health...))
	root.object("startupHealthConfig", namedSchema(reflect.TypeFor[libpodHealthConfig](), append(health[:len(health):len(health)], "Successes")...))

	root.object("log_configuration", namedSchema(reflect.TypeFor[libpodLogConfiguration](), "driver", "path", "size", "labels", "options"))
	addLibpodNestedSchemas(root)
	return root
}

func foldedNames(names ...string) map[string]struct{} {
	known := make(map[string]struct{}, len(names))
	for _, name := range names {
		known[canonicalFoldKey(name)] = struct{}{}
	}
	return known
}

// libpodContainerCreateKnownRootFields is every root name the create code has
// made a decision about: the pinned SpecGenerator fields and the names the
// inspector's own struct reads.
func libpodContainerCreateKnownRootFields() map[string]struct{} {
	known := foldedNames(libpodSpecGeneratorRootFields...)
	for field := range reflect.TypeFor[libpodContainerCreateRequest]().Fields() {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
			known[canonicalFoldKey(name)] = struct{}{}
		}
	}
	return known
}

// reportUnknownFields logs one line naming the body's unknown fields when
// unknown_fields is warn. It never decides the request, and with the option
// off it returns before touching the body.
func (p libpodContainerCreatePolicy) reportUnknownFields(logger *slog.Logger, r *http.Request, body []byte) {
	if !p.warnUnknownFields {
		return
	}
	reportUnknownFieldsFor(libpodContainerCreateSchema, p.allowedUnknownFields, "libpod container create", logger, r, body)
}

// denyUnknownFields refuses a body that carries an unknown field with a
// non-zero value when unknown_fields is deny. See
// containerCreatePolicy.denyUnknownFields for the zero-value rule.
func (p libpodContainerCreatePolicy) denyUnknownFields(body []byte) error {
	if !p.denyUnknownFieldsMode {
		return nil
	}
	return denyUnknownFieldsFor(libpodContainerCreateSchema, p.allowedUnknownFields, "libpod container create", "libpod_container_create", body)
}
