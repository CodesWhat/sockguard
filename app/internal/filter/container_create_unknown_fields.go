package filter

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// container_create_unknown_fields.go reports the keys of a container create
// body that the create structs do not name and containerCreateInertFields does
// not classify. encoding/json drops those keys when the body is decoded and the
// proxy forwards the original bytes, so each one reaches the daemon unread.
//
// The walk is a separate pass over the raw root and HostConfig objects, in the
// way denyLegacyRootHostConfigReason is, so the pooled decode target
// (containerCreateRequest) and its resetForReuse stay as they were. It runs
// only while ContainerCreateOptions.WarnUnknownFields is set.

const (
	// containerCreateUnknownFieldLogLimit and the echoRefusedKey cut bound the
	// log line in both directions: every byte of the body cap can be key names,
	// so an unbounded line would be a caller-controlled log amplifier.
	containerCreateUnknownFieldLogLimit = 8

	containerCreateHostConfigKey = "HostConfig"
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
	return root, hostConfig
}

// containerCreateUnknownFieldNames returns the names in a create body's root
// and HostConfig objects that no known-field entry classifies, sorted. HostConfig
// names carry a "HostConfig." prefix. A body that is not a JSON object, or a
// HostConfig that is not one, yields nothing: the struct decode and the gates
// own those verdicts.
func containerCreateUnknownFieldNames(body []byte) []string {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}

	hostConfigFold := canonicalFoldKey(containerCreateHostConfigKey)
	var unknown []string
	for key, value := range root {
		folded := canonicalFoldKey(key)
		if _, ok := containerCreateKnownRootFields[folded]; !ok {
			unknown = append(unknown, key)
			continue
		}
		if folded != hostConfigFold {
			continue
		}
		var hostConfig map[string]json.RawMessage
		if err := json.Unmarshal(value, &hostConfig); err != nil {
			continue
		}
		for name := range hostConfig {
			if _, ok := containerCreateKnownHostConfigFields[canonicalFoldKey(name)]; !ok {
				unknown = append(unknown, containerCreateHostConfigKey+"."+name)
			}
		}
	}
	slices.Sort(unknown)
	return unknown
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
	if !p.warnUnknownFields || logger == nil {
		return
	}
	unknown := containerCreateUnknownFieldNames(body)
	if len(unknown) == 0 {
		return
	}
	logger.Log(r.Context(), slog.LevelWarn, "container create request body carries fields this build does not inspect; they are allowed while unknown_fields is warn",
		"unknown_fields", logging.SafeString(formatContainerCreateUnknownFields(unknown)),
		"unknown_field_count", len(unknown),
		"method", logging.SafeString(r.Method),
		"path", logging.SafeString(r.URL.Path),
	)
}
