package config

import (
	"reflect"
	"strings"

	"github.com/spf13/viper"
)

// blockEnvNames are the variable names that spell a block of settings, such as
// SOCKGUARD_OTLP. Viper reads one as a value for the whole block, which hid
// every setting under it, so Load never looks them up.
var blockEnvNames = blockNames(reflect.TypeFor[Config](), "")

func blockNames(t reflect.Type, prefix string) map[string]bool {
	names := map[string]bool{}
	for field := range t.Fields() {
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		name, squash := mapstructureTag(field)
		if !field.IsExported() || kind.Kind() != reflect.Struct {
			continue
		}
		path := prefix
		if !squash {
			path = strings.TrimPrefix(prefix+"."+name, ".")
			names[envName(path)] = true
		}
		for nested := range blockNames(kind, path) {
			names[nested] = true
		}
	}
	return names
}

// envName is the variable Viper reads for key.
func envName(key string) string {
	return envVarPrefix + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

// envKeys is Load's "." to "_" key replacer, except that it gives a block no
// name to look up.
type envKeys struct{}

func (envKeys) Replace(name string) string {
	name = strings.ReplaceAll(name, ".", "_")
	if blockEnvNames[name] {
		return ""
	}
	return name
}

// newEnvViper returns a Viper that reads SOCKGUARD_* variables.
func newEnvViper() *viper.Viper {
	v := viper.NewWithOptions(viper.EnvKeyReplacer(envKeys{}))
	v.SetEnvPrefix("SOCKGUARD")
	v.AutomaticEnv()
	return v
}
