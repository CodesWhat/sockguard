package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// container_create_unknown_fields.go reports the keys of a container create
// body that the create structs do not name and containerCreateInertFields does
// not classify. encoding/json drops those keys when the body is decoded and the
// proxy forwards the original bytes, so each one reaches the daemon unread.
//
// The walk is a separate pass over the raw body, in the way
// denyLegacyRootHostConfigReason is, so the pooled decode target
// (containerCreateRequest) and its resetForReuse stay as they were. It covers
// the root, HostConfig, Mounts and their option objects, LogConfig, Healthcheck
// and each NetworkingConfig.EndpointsConfig entry. It runs only while
// ContainerCreateOptions.WarnUnknownFields or DenyUnknownFields is set.

const (
	// containerCreateUnknownFieldLogLimit and the echoRefusedKey cut bound the
	// log line in both directions: every byte of the body cap can be key names,
	// so an unbounded line would be a caller-controlled log amplifier.
	containerCreateUnknownFieldLogLimit = 8

	containerCreateHostConfigKey = "HostConfig"

	// reasonCodeContainerCreateUnknownField is the reason code of a create
	// refused under unknown_fields: deny.
	reasonCodeContainerCreateUnknownField = "container_create_unknown_field"
)

// containerCreateKnownRootFields and containerCreateKnownHostConfigFields hold
// every field name the create code has made a decision about: the ones the
// structs name (a gate reads them) and the ones containerCreateInertFields
// judges safe to pass. Keys are canonicalFoldKey forms, so a case variant of a
// known name is known, the way both daemons' decoders bind it.
var containerCreateKnownRootFields, containerCreateKnownHostConfigFields = buildContainerCreateKnownFields()

func buildContainerCreateKnownFields() (root, hostConfig map[string]struct{}) {
	root = map[string]struct{}{}
	hostConfig = map[string]struct{}{}

	for typ, set := range map[reflect.Type]map[string]struct{}{
		reflect.TypeFor[containerCreateRequest]():    root,
		reflect.TypeFor[containerCreateHostConfig](): hostConfig,
	} {
		for field := range typ.Fields() {
			if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
				set[canonicalFoldKey(name)] = struct{}{}
			}
		}
	}
	for _, classified := range []map[string]string{containerCreateInertFields, containerCreateStructOnlyFields} {
		for scoped := range classified {
			scope, name, _ := strings.Cut(scoped, ".")
			switch scope {
			case "root":
				root[canonicalFoldKey(name)] = struct{}{}
			case containerCreateHostConfigKey:
				hostConfig[canonicalFoldKey(name)] = struct{}{}
			}
		}
	}
	// KernelMemory and KernelMemoryTCP left the swagger in API 1.42, so the
	// snapshot and inert list don't carry them, but the engine's Resources
	// struct still decodes both and current daemons ignore them. A client
	// pinned to an older API version sends them, so they're known here.
	for _, name := range []string{"KernelMemory", "KernelMemoryTCP"} {
		hostConfig[canonicalFoldKey(name)] = struct{}{}
	}
	return root, hostConfig
}

// containerCreateUnknownField is one body key no known set classifies. path is
// the dotted location. Every segment before the last comes from the schema, so
// "HostConfig.Mounts[].Foo" never carries client text ahead of the unknown key
// itself. zero is true when the value is JSON null, false, 0, "", [] or {},
// which the daemon's decoder binds to the zero value it would have had anyway
// and deny mode lets through.
type containerCreateUnknownField struct {
	path string
	zero bool
}

// containerCreateSchema describes one JSON object of the create body: the
// names (canonicalFoldKey forms) the build has decided about, and the nested
// objects that get a known set of their own. A name in objects, arrays or maps
// is also in known.
type containerCreateSchema struct {
	known   map[string]struct{}
	objects map[string]containerCreateChild
	arrays  map[string]containerCreateChild
	maps    map[string]containerCreateChild
}

// containerCreateChild is a nested schema plus the spelling its path segment
// uses in a report.
type containerCreateChild struct {
	name   string
	schema *containerCreateSchema
}

func newContainerCreateSchema(known map[string]struct{}) *containerCreateSchema {
	return &containerCreateSchema{
		known:   known,
		objects: map[string]containerCreateChild{},
		arrays:  map[string]containerCreateChild{},
		maps:    map[string]containerCreateChild{},
	}
}

// namedSchema builds a schema from the Moby field names of one object plus the
// json tags of the create struct that mirrors it, so a field a gate already
// reads can't be reported as unknown by a stale list.
func namedSchema(structType reflect.Type, names ...string) *containerCreateSchema {
	known := map[string]struct{}{}
	for _, name := range names {
		known[canonicalFoldKey(name)] = struct{}{}
	}
	for field := range structType.Fields() {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
			known[canonicalFoldKey(name)] = struct{}{}
		}
	}
	return newContainerCreateSchema(known)
}

func (s *containerCreateSchema) object(name string, child *containerCreateSchema) {
	s.objects[canonicalFoldKey(name)] = containerCreateChild{name: name, schema: child}
}

func (s *containerCreateSchema) array(name string, child *containerCreateSchema) {
	s.arrays[canonicalFoldKey(name)] = containerCreateChild{name: name, schema: child}
}

func (s *containerCreateSchema) mapOf(name string, child *containerCreateSchema) {
	s.maps[canonicalFoldKey(name)] = containerCreateChild{name: name, schema: child}
}

// containerCreateBodySchema is the root schema. The root and HostConfig sets
// come from the struct tags and the classified lists above. The nested sets
// are the Moby API's field lists for each object: Mount and its option
// objects, LogConfig, HealthConfig and EndpointSettings (with its IPAMConfig).
// The create body is flat, so Config.Healthcheck sits at the root as
// Healthcheck.
var containerCreateBodySchema = buildContainerCreateSchema()

func buildContainerCreateSchema() *containerCreateSchema {
	root := newContainerCreateSchema(containerCreateKnownRootFields)
	hostConfig := newContainerCreateSchema(containerCreateKnownHostConfigFields)

	driverConfig := namedSchema(reflect.TypeFor[containerCreateMountVolumeDriverConfig](), "Name", "Options")
	volumeOptions := namedSchema(reflect.TypeFor[containerCreateMountVolumeOptions](), "NoCopy", "Labels", "DriverConfig", "Subpath")
	volumeOptions.object("DriverConfig", driverConfig)
	mount := namedSchema(reflect.TypeFor[containerCreateMount](),
		"Type", "Source", "Target", "ReadOnly", "Consistency", "BindOptions", "VolumeOptions", "ImageOptions", "TmpfsOptions", "ClusterOptions")
	mount.object("BindOptions", namedSchema(reflect.TypeFor[containerCreateMountBindOptions](),
		"Propagation", "NonRecursive", "CreateMountpoint", "ReadOnlyNonRecursive", "ReadOnlyForceRecursive"))
	mount.object("VolumeOptions", volumeOptions)
	mount.object("ImageOptions", namedSchema(reflect.TypeFor[containerCreateMountImageOptions](), "Subpath"))
	mount.object("TmpfsOptions", namedSchema(reflect.TypeFor[containerCreateMountTmpfsOptions](), "SizeBytes", "Mode", "Options"))
	hostConfig.array("Mounts", mount)
	hostConfig.object("LogConfig", namedSchema(reflect.TypeFor[containerCreateLogConfig](), "Type", "Config"))
	root.object("HostConfig", hostConfig)

	root.object("Healthcheck", namedSchema(reflect.TypeFor[containerCreateHealthcheck](),
		"Test", "Interval", "Timeout", "Retries", "StartPeriod", "StartInterval"))

	endpoint := namedSchema(reflect.TypeFor[networkEndpointConfig](),
		"IPAMConfig", "Links", "Aliases", "MacAddress", "DriverOpts", "GwPriority", "NetworkID", "EndpointID",
		"Gateway", "IPAddress", "IPPrefixLen", "IPv6Gateway", "GlobalIPv6Address", "GlobalIPv6PrefixLen", "DNSNames")
	endpoint.object("IPAMConfig", namedSchema(reflect.TypeFor[networkEndpointIPAMConfig](), "IPv4Address", "IPv6Address", "LinkLocalIPs"))
	networking := namedSchema(reflect.TypeFor[containerCreateNetworkingConfig](), "EndpointsConfig")
	networking.mapOf("EndpointsConfig", endpoint)
	root.object("NetworkingConfig", networking)
	return root
}

// isZeroJSONValue reports whether raw is a value the daemon's decoder leaves
// at its zero value: null, false, a number equal to zero, "", [] or {}.
func isZeroJSONValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case 'n':
		return string(trimmed) == "null"
	case 'f':
		return string(trimmed) == "false"
	case '"':
		var text string
		return json.Unmarshal(trimmed, &text) == nil && text == ""
	case '[':
		var list []json.RawMessage
		return json.Unmarshal(trimmed, &list) == nil && len(list) == 0
	case '{':
		var object map[string]json.RawMessage
		return json.Unmarshal(trimmed, &object) == nil && len(object) == 0
	default:
		number, err := strconv.ParseFloat(string(trimmed), 64)
		return err == nil && number == 0
	}
}

// walkUnknown records every key of the object in raw that s does not know,
// then descends into the nested objects s names. found maps a path to whether
// any occurrence of it held a non-zero value. A value that is not the expected
// shape yields nothing: the struct decode and the gates own those verdicts.
func (s *containerCreateSchema) walkUnknown(raw json.RawMessage, prefix string, allowed map[string]struct{}, found map[string]bool) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return
	}
	for key, value := range object {
		folded := canonicalFoldKey(key)
		if _, ok := s.known[folded]; !ok {
			path := prefix + key
			if _, ok := allowed[canonicalFoldKey(path)]; ok {
				continue
			}
			found[path] = found[path] || !isZeroJSONValue(value)
			continue
		}
		if child, ok := s.objects[folded]; ok {
			child.schema.walkUnknown(value, prefix+child.name+".", allowed, found)
		}
		if child, ok := s.arrays[folded]; ok {
			var entries []json.RawMessage
			if err := json.Unmarshal(value, &entries); err == nil {
				for _, entry := range entries {
					child.schema.walkUnknown(entry, prefix+child.name+"[].", allowed, found)
				}
			}
		}
		if child, ok := s.maps[folded]; ok {
			var entries map[string]json.RawMessage
			if err := json.Unmarshal(value, &entries); err == nil {
				for _, entry := range entries {
					child.schema.walkUnknown(entry, prefix+child.name+".*.", allowed, found)
				}
			}
		}
	}
}

// containerCreateUnknownFields returns the keys in a create body, at every
// depth the schema covers, that no known set classifies, sorted by path. A
// path that repeats (the same unknown key in two Mounts entries) appears once
// and is non-zero when any occurrence is. A body that is not a JSON object
// yields nothing.
func containerCreateUnknownFields(body []byte) []containerCreateUnknownField {
	return containerCreateBodySchema.unknownFields(body)
}

// unknownFields is containerCreateUnknownFields for any schema, so the libpod
// create walk shares the walker and the report shape.
func (s *containerCreateSchema) unknownFields(body []byte) []containerCreateUnknownField {
	return s.unknownFieldsExcept(body, nil)
}

// unknownFieldsExcept is unknownFields minus the paths in allowed, a set of
// canonicalFoldKey-folded dotted paths from allowed_unknown_fields. A listed
// path is treated as known: it is neither reported nor refused.
func (s *containerCreateSchema) unknownFieldsExcept(body []byte, allowed map[string]struct{}) []containerCreateUnknownField {
	found := map[string]bool{}
	s.walkUnknown(body, "", allowed, found)
	if len(found) == 0 {
		return nil
	}
	unknown := make([]containerCreateUnknownField, 0, len(found))
	for path, nonZero := range found {
		unknown = append(unknown, containerCreateUnknownField{path: path, zero: !nonZero})
	}
	slices.SortFunc(unknown, func(a, b containerCreateUnknownField) int { return strings.Compare(a.path, b.path) })
	return unknown
}

// containerCreateUnknownFieldNames returns the paths of containerCreateUnknownFields.
func containerCreateUnknownFieldNames(body []byte) []string {
	var names []string
	for _, field := range containerCreateUnknownFields(body) {
		names = append(names, field.path)
	}
	return names
}

// formatContainerCreateUnknownFields caps names at the log limit and quotes
// each with %+q after the echoRefusedKey cut, which keeps the line ASCII and
// stops a key from carrying a newline or a forged attribute into the log.
func formatContainerCreateUnknownFields(names []string) string {
	extra := 0
	if len(names) > containerCreateUnknownFieldLogLimit {
		extra = len(names) - containerCreateUnknownFieldLogLimit
		names = names[:containerCreateUnknownFieldLogLimit]
	}
	quoted := make([]string, 0, len(names)+1)
	for _, name := range names {
		quoted = append(quoted, fmt.Sprintf("%+q", echoRefusedKey(name)))
	}
	if extra > 0 {
		quoted = append(quoted, fmt.Sprintf("+%d more", extra))
	}
	return strings.Join(quoted, ", ")
}

// reportUnknownFields logs one line naming the body's unknown fields when
// unknown_fields is warn. It never decides the request. With the option off it
// returns before touching the body.
func (p containerCreatePolicy) reportUnknownFields(logger *slog.Logger, r *http.Request, body []byte) {
	if !p.warnUnknownFields {
		return
	}
	reportUnknownFieldsFor(containerCreateBodySchema, p.allowedUnknownFields, "container create", logger, r, body)
}

// reportUnknownFieldsFor is the warn line shared by both create routes.
// subject is the request name the line starts with.
func reportUnknownFieldsFor(schema *containerCreateSchema, allowed map[string]struct{}, subject string, logger *slog.Logger, r *http.Request, body []byte) {
	if logger == nil {
		return
	}
	unknown := schema.unknownFieldsExcept(body, allowed)
	if len(unknown) == 0 {
		return
	}
	names := make([]string, 0, len(unknown))
	zeroValued := 0
	for _, field := range unknown {
		names = append(names, field.path)
		if field.zero {
			zeroValued++
		}
	}
	logger.Log(r.Context(), slog.LevelWarn, subject+" request body carries fields this build does not inspect; they are allowed while unknown_fields is warn",
		"unknown_fields", logging.SafeString(formatContainerCreateUnknownFields(names)),
		"unknown_field_count", len(unknown),
		"zero_valued_unknown_field_count", zeroValued,
		"method", logging.SafeString(r.Method),
		"path", logging.SafeString(r.URL.Path),
	)
}

// denyUnknownFields refuses a body that carries an unknown field with a
// non-zero value when unknown_fields is deny, naming the first one in sorted
// order. An unknown field holding null, false, 0, "", [] or {} passes: the
// daemon's decoder reads it as the zero value it would have had anyway.
// readBoundedBody has already run rejectAmbiguousBodyKeys by the time the body
// gets here, so the walk never sees two spellings of one field.
func (p containerCreatePolicy) denyUnknownFields(body []byte) error {
	if !p.denyUnknownFieldsMode {
		return nil
	}
	return denyUnknownFieldsFor(containerCreateBodySchema, p.allowedUnknownFields, "container create", "container_create", body)
}

// denyUnknownFieldsFor is the refusal shared by both create routes. subject is
// the request name and configBlock the request_body key an operator edits.
func denyUnknownFieldsFor(schema *containerCreateSchema, allowed map[string]struct{}, subject, configBlock string, body []byte) error {
	for _, field := range schema.unknownFieldsExcept(body, allowed) {
		if field.zero {
			continue
		}
		return newRequestRejectionErrorWithCode(http.StatusForbidden, reasonCodeContainerCreateUnknownField,
			fmt.Sprintf("%s denied: field %+q is not inspected by this build and carries a value; set %s.unknown_fields to allow or warn to forward it", subject, echoRefusedKey(field.path), configBlock))
	}
	return nil
}

// foldedUnknownFieldPaths builds the lookup set for allowed_unknown_fields.
// Each path is folded whole: the separators, "[]" and "*" are fixed under
// canonicalFoldKey, so folding the string equals folding each segment. It runs
// once at policy build time, so the request path does no parsing.
func foldedUnknownFieldPaths(paths []string) map[string]struct{} {
	if len(paths) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		set[canonicalFoldKey(path)] = struct{}{}
	}
	return set
}

// checkAllowedUnknownField reports why path can't go in allowed_unknown_fields
// for this schema, or nil. The path has to be in the form the walker reports:
// every segment before the last names an object the walk descends into
// (Name, Name[] for an array entry, Name.* for a map entry), and the last is a
// plain key the schema doesn't already know. Names match with canonicalFoldKey.
func (s *containerCreateSchema) checkAllowedUnknownField(path string) error {
	if path == "" || strings.TrimSpace(path) != path {
		return fmt.Errorf("must be a non-empty dotted path without surrounding whitespace")
	}
	segments := strings.Split(path, ".")
	current := s
	for i := 0; i < len(segments); i++ {
		segment := segments[i]
		if segment == "" {
			return fmt.Errorf("has an empty path segment")
		}
		if i == len(segments)-1 {
			if strings.ContainsAny(segment, "[]*") {
				return fmt.Errorf("must end in a plain field name, not %q", segment)
			}
			if _, known := current.known[canonicalFoldKey(segment)]; known {
				return fmt.Errorf("names a field that is already known; remove it")
			}
			return nil
		}
		if name, isArray := strings.CutSuffix(segment, "[]"); isArray {
			child, ok := current.arrays[canonicalFoldKey(name)]
			if !ok {
				return fmt.Errorf("segment %q is not an array of objects this build walks", segment)
			}
			current = child.schema
			continue
		}
		folded := canonicalFoldKey(segment)
		if child, ok := current.objects[folded]; ok {
			current = child.schema
			continue
		}
		if child, ok := current.maps[folded]; ok {
			if i+2 >= len(segments) || segments[i+1] != "*" {
				return fmt.Errorf("segment %q is a map, so its entries are written %q", segment, segment+".*.<name>")
			}
			i++
			current = child.schema
			continue
		}
		return fmt.Errorf("segment %q is not an object this build walks", segment)
	}
	return nil
}

// CheckContainerCreateAllowedUnknownField reports why path is not a valid
// request_body.container_create.allowed_unknown_fields entry, or nil.
func CheckContainerCreateAllowedUnknownField(path string) error {
	return containerCreateBodySchema.checkAllowedUnknownField(path)
}

// CheckLibpodContainerCreateAllowedUnknownField is the libpod_container_create
// counterpart of CheckContainerCreateAllowedUnknownField.
func CheckLibpodContainerCreateAllowedUnknownField(path string) error {
	return libpodContainerCreateSchema.checkAllowedUnknownField(path)
}
