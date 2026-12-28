package filter

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// mutation_fields.go implements the set_container_fields admission mutation:
// it overwrites chosen settings on container create, whatever the client sent.
// It runs before the container-create inspector, image trust and ownership, so
// a forced value passes the same checks a client-written one would.

// ContainerFieldsMutationOptions overwrites settings on container create. A
// nil field is left as the client sent it. A non-nil empty SecurityOpt clears
// the client's list.
type ContainerFieldsMutationOptions struct {
	User          *string
	NetworkMode   *string
	SecurityOpt   []string
	RestartPolicy *RestartPolicyMutationOptions
	LogConfig     *LogConfigMutationOptions
	CgroupParent  *string
}

// RestartPolicyMutationOptions is the whole HostConfig.RestartPolicy to set.
type RestartPolicyMutationOptions struct {
	Name              string
	MaximumRetryCount int
}

// LogConfigMutationOptions is the whole HostConfig.LogConfig to set.
type LogConfigMutationOptions struct {
	Type   string
	Config map[string]string
}

// applySetContainerFields overwrites the configured settings on a container
// create body. The daemon matches JSON keys case-insensitively, so each write
// removes every other spelling of the key it sets.
//
// NetworkMode alone doesn't decide which networks a container joins: every
// NetworkingConfig.EndpointsConfig entry attaches one. A forced network mode
// therefore drops each entry that isn't named exactly like it.
func applySetContainerFields(doc map[string]any, surface string, fields ContainerFieldsMutationOptions) (string, error) {
	switch surface {
	case mutationSurfaceContainerCreate:
	case mutationSurfaceLibpodContainerCreate:
		changed, err := applyLibpodContainerFields(doc, fields)
		if err != nil {
			return "", err
		}
		if changed {
			return mutationOutcomeApplied, nil
		}
		return mutationOutcomeNoop, nil
	default:
		return mutationOutcomeNoop, nil
	}

	changed := false
	if fields.User != nil {
		changed = forceFoldedValue(doc, "User", *fields.User)
	}

	if values := hostConfigValues(fields); len(values) > 0 {
		hostConfig, err := NestedObject(doc, "HostConfig")
		if err != nil {
			return "", fmt.Errorf("set_container_fields: %w", err)
		}
		for name, value := range values {
			if forceFoldedValue(hostConfig, name, value) {
				changed = true
			}
		}
	}

	if fields.NetworkMode != nil {
		dropped, err := dropOtherEndpoints(doc, *fields.NetworkMode)
		if err != nil {
			return "", fmt.Errorf("set_container_fields: %w", err)
		}
		changed = changed || dropped
	}

	if changed {
		return mutationOutcomeApplied, nil
	}
	return mutationOutcomeNoop, nil
}

// enforcedCgroupParent is the cgroup parent an enforce rule writes on every
// create on surface, or "" when none does.
func (e *mutationEngine) enforcedCgroupParent(surface string) string {
	for _, rule := range e.rulesFor(surface) {
		if rule.kind == mutationRuleSetContainerFields && rule.mode == "enforce" && rule.fields.CgroupParent != nil {
			return *rule.fields.CgroupParent
		}
	}
	return ""
}

// hostConfigValues builds the configured HostConfig values in the shapes the
// mutation document decoder produces, so an equal client value compares equal.
// It returns fresh containers on every call: the document takes ownership.
func hostConfigValues(fields ContainerFieldsMutationOptions) map[string]any {
	values := make(map[string]any)
	if fields.NetworkMode != nil {
		values["NetworkMode"] = *fields.NetworkMode
	}
	if fields.SecurityOpt != nil {
		options := make([]any, len(fields.SecurityOpt))
		for i, option := range fields.SecurityOpt {
			options[i] = option
		}
		values["SecurityOpt"] = options
	}
	if policy := fields.RestartPolicy; policy != nil {
		values["RestartPolicy"] = map[string]any{
			"Name":              policy.Name,
			"MaximumRetryCount": json.Number(strconv.Itoa(policy.MaximumRetryCount)),
		}
	}
	if logConfig := fields.LogConfig; logConfig != nil {
		options := make(map[string]any, len(logConfig.Config))
		for name, value := range logConfig.Config {
			options[name] = value
		}
		values["LogConfig"] = map[string]any{"Type": logConfig.Type, "Config": options}
	}
	if fields.CgroupParent != nil {
		values["CgroupParent"] = *fields.CgroupParent
	}
	return values
}

// forceFoldedValue makes want the only value in m under any spelling of name,
// and reports whether it wrote. A single spelling that already holds want is
// left alone, so an unchanged body is forwarded byte for byte.
func forceFoldedValue(m map[string]any, name string, want any) bool {
	var variants []string
	equal := false
	for key, value := range m {
		if strings.EqualFold(key, name) {
			variants = append(variants, key)
			equal = reflect.DeepEqual(value, want)
		}
	}
	if len(variants) == 1 && equal {
		return false
	}
	for _, key := range variants {
		delete(m, key)
	}
	m[name] = want
	return true
}

// dropOtherEndpoints removes every EndpointsConfig entry whose name isn't
// network, and the NetworkID of the entry it keeps: the daemon joins the
// network NetworkID names and ignores the entry's own name. An absent or null NetworkingConfig or EndpointsConfig names no
// endpoint and stays as it is; an emptied map is left empty, which is what the
// Docker CLI sends for a create with no endpoint settings.
func dropOtherEndpoints(doc map[string]any, network string) (bool, error) {
	changed := false
	for key, value := range doc {
		if !strings.EqualFold(key, "NetworkingConfig") || value == nil {
			continue
		}
		networking, ok := value.(map[string]any)
		if !ok {
			return false, fmt.Errorf("NetworkingConfig must be an object")
		}
		for endpointsKey, endpointsValue := range networking {
			if !strings.EqualFold(endpointsKey, "EndpointsConfig") || endpointsValue == nil {
				continue
			}
			endpoints, ok := endpointsValue.(map[string]any)
			if !ok {
				return false, fmt.Errorf("NetworkingConfig.EndpointsConfig must be an object")
			}
			for name, endpoint := range endpoints {
				if name != network {
					delete(endpoints, name)
					changed = true
					continue
				}
				if endpoint == nil {
					continue
				}
				settings, ok := endpoint.(map[string]any)
				if !ok {
					return false, fmt.Errorf("NetworkingConfig.EndpointsConfig entries must be objects")
				}
				for field := range settings {
					if strings.EqualFold(field, "NetworkID") {
						delete(settings, field)
						changed = true
					}
				}
			}
		}
	}
	return changed, nil
}
