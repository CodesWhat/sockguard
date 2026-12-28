package config

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logopt"
)

// The kinds a PolicyChange reports.
const (
	PolicyChangeAdded    = "added"
	PolicyChangeRemoved  = "removed"
	PolicyChangeModified = "modified"
)

// PolicyChange identifies a structural change without disclosing either value.
// Collection positions are indices; user-controlled map keys are never paths.
type PolicyChange struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

// PolicyChanges compares configurations after defaults and validation. Ordered
// lists retain their positions; maps are compared without exposing keys or
// values. Private parser provenance is not configuration.
func PolicyChanges(active, candidate *Config) []PolicyChange {
	changes := make([]PolicyChange, 0)
	var walk func(string, reflect.Value, reflect.Value)
	walk = func(prefix string, before, after reflect.Value) {
		if before.Kind() == reflect.Pointer {
			if before.IsNil() || after.IsNil() {
				if before.IsNil() != after.IsNil() {
					kind := PolicyChangeAdded
					if after.IsNil() {
						kind = PolicyChangeRemoved
					}
					changes = append(changes, PolicyChange{prefix, kind})
				}
				return
			}
			walk(prefix, before.Elem(), after.Elem())
			return
		}
		switch before.Kind() {
		case reflect.Struct:
			for i := 0; i < before.NumField(); i++ {
				field := before.Type().Field(i)
				if !field.IsExported() {
					continue
				}
				name, squash := mapstructureTag(field)
				if name == "-" {
					continue
				}
				fieldPath := prefix
				if !squash {
					if name == "" {
						name = strings.ToLower(field.Name)
					}
					if fieldPath != "" {
						fieldPath += "."
					}
					fieldPath += name
				}
				walk(fieldPath, before.Field(i), after.Field(i))
			}
		case reflect.Slice, reflect.Array:
			// Unset and [] differ for query_keys and security_opt, and
			// neither has an element for the walk below to report.
			emptyDiffers := strings.HasSuffix(prefix, ".match.query_keys") ||
				strings.HasSuffix(prefix, ".set_container_fields.security_opt")
			if emptyDiffers && before.IsNil() != after.IsNil() {
				kind := PolicyChangeAdded
				if after.IsNil() {
					kind = PolicyChangeRemoved
				}
				changes = append(changes, PolicyChange{prefix, kind})
				return
			}
			for i := 0; i < max(before.Len(), after.Len()); i++ {
				itemPath := fmt.Sprintf("%s[%d]", prefix, i)
				if i >= before.Len() {
					changes = append(changes, PolicyChange{itemPath, PolicyChangeAdded})
				} else if i >= after.Len() {
					changes = append(changes, PolicyChange{itemPath, PolicyChangeRemoved})
				} else {
					walk(itemPath, before.Index(i), after.Index(i))
				}
			}
		case reflect.Map:
			if before.Len() == 0 && after.Len() == 0 {
				return
			}
			if !reflect.DeepEqual(before.Interface(), after.Interface()) {
				changes = append(changes, PolicyChange{prefix, PolicyChangeModified})
			}
		default:
			if !reflect.DeepEqual(before.Interface(), after.Interface()) {
				changes = append(changes, PolicyChange{prefix, PolicyChangeModified})
			}
		}
	}
	walk("", reflect.ValueOf(active), reflect.ValueOf(candidate))
	slices.SortFunc(changes, func(a, b PolicyChange) int { return strings.Compare(a.Path, b.Path) })
	return changes
}

// AdminProjection returns the view of cfg that admin-visible comparisons use:
// the change summary, the restart-required indicator and the policy version
// digest.
//
// Those outputs are readable by whatever peer the admin listener admits, and
// each one is a function of the whole config. A field whose value is a secret
// would then act as an equality oracle: a candidate submitted to the diff
// endpoint reports no change exactly when its value matches the running one,
// and the digest lets the same guess be checked offline. So the secret values
// are replaced with a fixed placeholder before anything is compared or hashed.
// Names are kept, so adding or removing an entry still shows as a change; a
// changed value does not.
//
// Today that is the OTLP exporter headers, the log driver options a
// set_container_fields rule writes, which can hold a driver's credentials, and
// the userinfo and query of an allowed log destination. The
// input is not modified. Internal reload keeps comparing the full config, since
// a changed credential there must still be rejected as needing a restart.
func AdminProjection(cfg *Config) *Config {
	if cfg == nil {
		return nil
	}
	projected := *cfg
	if cfg.OTLP.Headers != nil {
		headers := make(map[string]string, len(cfg.OTLP.Headers))
		for name := range cfg.OTLP.Headers {
			headers[name] = "<redacted>"
		}
		projected.OTLP.Headers = headers
	}
	projected.Mutations.Rules = redactedLogOptions(cfg.Mutations.Rules)
	redactLogDestinations(&projected.RequestBody)
	projected.Clients.Profiles = slices.Clone(cfg.Clients.Profiles)
	for i := range projected.Clients.Profiles {
		redactLogDestinations(&projected.Clients.Profiles[i].RequestBody)
	}
	return &projected
}

// redactLogDestinations gives body copies of its allowed_log_endpoint_options
// lists that show each destination as the approval page does, so a changed host
// still counts as a change and a changed credential doesn't.
func redactLogDestinations(body *RequestBodyConfig) {
	for _, list := range []*[]string{
		&body.ContainerCreate.AllowedLogEndpointOptions,
		&body.LibpodContainerCreate.AllowedLogEndpointOptions,
		&body.Service.AllowedLogEndpointOptions,
		&body.LibpodPlayKube.AllowedLogEndpointOptions,
	} {
		*list = slices.Clone(*list)
		for i, entry := range *list {
			name, value, valued := strings.Cut(entry, "=")
			if !valued {
				continue
			}
			shown, ok := logopt.ShownAddress(name, value)
			if !ok {
				shown = "<redacted>"
			}
			(*list)[i] = name + "=" + shown
		}
	}
}

// redactedLogOptions returns rules with every set_container_fields log option
// value replaced. Rules that set none are shared with the input.
func redactedLogOptions(rules []MutationRuleConfig) []MutationRuleConfig {
	redacted := slices.Clone(rules)
	for i, rule := range redacted {
		if rule.SetContainerFields == nil || rule.SetContainerFields.LogConfig == nil || rule.SetContainerFields.LogConfig.Config == nil {
			continue
		}
		fields := *rule.SetContainerFields
		logConfig := *fields.LogConfig
		logConfig.Config = make(map[string]string, len(fields.LogConfig.Config))
		for name := range fields.LogConfig.Config {
			logConfig.Config[name] = "<redacted>"
		}
		fields.LogConfig = &logConfig
		redacted[i].SetContainerFields = &fields
	}
	return redacted
}
