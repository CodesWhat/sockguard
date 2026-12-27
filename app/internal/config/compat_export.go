package config

import (
	"fmt"
	"log/slog"
	"os"
	"reflect"
)

// CompatConversion is the configuration the compat variables alone produce, for
// writing it out as a config file.
type CompatConversion struct {
	// Config is the built-in defaults with the compat aliases and ApplyCompat
	// applied: no config file and no SOCKGUARD_* overlay.
	Config *Config
	// Defaults is what Config started from.
	Defaults *Config
	// Variables names the compat variables present, never their values.
	Variables []string
	// Flavor is "Tecnativa" or "LinuxServer", empty when no rules were generated.
	Flavor string
}

// CompatVariableNames returns every rule-generating compat variable name.
func CompatVariableNames() []string {
	return append([]string(nil), compatVars...)
}

// ConvertCompatEnvironment applies the compat environment to the built-in
// defaults, the way Load and startup do.
func ConvertCompatEnvironment(logger *slog.Logger) (*CompatConversion, error) {
	defaults, err := LoadBytes(nil)
	if err != nil {
		return nil, err
	}
	cfg, err := LoadBytes(nil)
	if err != nil {
		return nil, err
	}

	result := &CompatConversion{Config: cfg, Defaults: defaults, Variables: CompatEnvironmentVariables()}
	applyCompatEnvAliases(cfg)
	for _, name := range []string{"SOCKET_PATH", "LOG_LEVEL"} {
		if _, ok := os.LookupEnv(name); ok {
			result.Variables = append(result.Variables, name)
		}
	}
	if ApplyCompat(cfg, logger) {
		result.Flavor = "Tecnativa"
		if linuxServerFlavorActive() {
			result.Flavor = "LinuxServer"
		}
	}
	return result, nil
}

// Setting is one scalar config key, as a dotted YAML path, and its value.
type Setting struct {
	Key   string
	Value any
}

// ChangedSettings returns every setting other than rules that differs between
// base and cfg, in the order the Config struct declares them. It fails on a
// difference it can't express as a scalar rather than leaving it out.
func ChangedSettings(base, cfg *Config) ([]Setting, error) {
	var changed []Setting
	err := diffSettings("", reflect.ValueOf(*base), reflect.ValueOf(*cfg), &changed)
	return changed, err
}

func diffSettings(prefix string, base, cfg reflect.Value, changed *[]Setting) error {
	typ := base.Type()
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if !field.IsExported() {
			continue
		}
		name, squash := mapstructureTag(field)
		if prefix == "" && name == "rules" {
			continue
		}
		key := prefix
		if !squash {
			if key != "" {
				key += "."
			}
			key += name
		}

		before, after := base.Field(i), cfg.Field(i)
		if before.Kind() == reflect.Struct {
			if err := diffSettings(key, before, after, changed); err != nil {
				return err
			}
			continue
		}
		if reflect.DeepEqual(before.Interface(), after.Interface()) {
			continue
		}
		switch after.Kind() {
		case reflect.Bool, reflect.String, reflect.Int, reflect.Int64:
			*changed = append(*changed, Setting{Key: key, Value: after.Interface()})
		default:
			return fmt.Errorf("can't write changed setting %s of type %s", key, after.Type())
		}
	}
	return nil
}
