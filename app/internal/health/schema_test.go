package health

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for the /health and /ready body is generated from
// HealthResponse and committed under website/public/schema/. Regenerate with:
//
//	cd app && go test ./internal/health/ -run TestHealthJSONSchemaIsCurrent -update-schema

var healthSchemaEnums = map[string][]string{
	"HealthResponse.Status": {healthStatusHealthy, healthStatusUnhealthy},
	"HealthResponse.Upstream": {
		upstreamStatusConnected, upstreamStatusReady, upstreamStatusUnreachable, upstreamStatusChecking,
	},
	"HealthResponse.Error": {healthErrorUpstreamUnreachable, healthErrorListenerNotServing, healthErrorCheckInProgress},
	"ListenerStatus.Role":  {string(inbound.RoleMain), string(inbound.RoleAdmin), string(inbound.RoleHealth)},
	"ListenerStatus.Network": {
		string(inbound.NetworkUnix), string(inbound.NetworkTCP),
	},
	"ListenerStatus.State": {
		ListenerStateBound, ListenerStateServing, ListenerStateDraining, ListenerStateFailed, ListenerStateStopped,
	},
}

func TestHealthJSONSchemaIsCurrent(t *testing.T) {
	docs, err := schematest.SourceDocs(".")
	if err != nil {
		t.Fatal(err)
	}
	root, err := schematest.Object(reflect.TypeFor[HealthResponse](), docs, healthSchemaEnums)
	if err != nil {
		t.Fatal(err)
	}
	root["$schema"] = schematest.Draft
	root["$id"] = "https://getsockguard.com/schema/health.schema.json"
	root["title"] = "Sockguard health and readiness response"
	root["description"] = "The JSON body of the /health and /ready endpoints. The status code is 200 when healthy and 503 otherwise. Ignore fields you don't know. The separate health-only listener answers with a status code and no body. Generated from app/internal/health; do not edit by hand."
	got, err := schematest.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Sync(filepath.Join("..", "..", "..", "website", "public", "schema", "health.schema.json"), got); err != nil {
		t.Fatal(err)
	}
}

func TestHealthSchemaEnumsCoverEveryConstant(t *testing.T) {
	prefixed := func(prefix string) func(string, string) bool {
		return func(name, _ string) bool { return strings.HasPrefix(name, prefix) }
	}
	typed := func(want string) func(string, string) bool {
		return func(_, typeName string) bool { return typeName == want }
	}
	for _, tc := range []struct {
		field, dir string
		match      func(string, string) bool
	}{
		{"HealthResponse.Status", ".", prefixed("healthStatus")},
		{"HealthResponse.Upstream", ".", prefixed("upstreamStatus")},
		{"HealthResponse.Error", ".", prefixed("healthError")},
		{"ListenerStatus.State", ".", prefixed("ListenerState")},
		{"ListenerStatus.Role", "../inbound", typed("Role")},
		{"ListenerStatus.Network", "../inbound", typed("Network")},
	} {
		want, err := schematest.Constants(tc.dir, tc.match)
		if err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(healthSchemaEnums[tc.field]))
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.field, got, want)
		}
	}
}
