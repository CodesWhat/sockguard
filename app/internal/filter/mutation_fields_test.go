package filter

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func setFieldsOptions(mode string, fields ContainerFieldsMutationOptions) Options {
	return Options{Mutation: MutationOptions{Rules: []MutationRuleOptions{{
		ID:                 "fields",
		Mode:               mode,
		Surfaces:           []string{mutationSurfaceContainerCreate},
		SetContainerFields: &fields,
	}}}}
}

func allContainerFields() ContainerFieldsMutationOptions {
	user, network, cgroup := "1000:1000", "agents", "/agents"
	return ContainerFieldsMutationOptions{
		User:          &user,
		NetworkMode:   &network,
		SecurityOpt:   []string{"no-new-privileges:true"},
		RestartPolicy: &RestartPolicyMutationOptions{Name: "on-failure", MaximumRetryCount: 3},
		LogConfig:     &LogConfigMutationOptions{Type: "json-file", Config: map[string]string{"max-size": "10m"}},
		CgroupParent:  &cgroup,
	}
}

func TestSetContainerFieldsForwardsExactBody(t *testing.T) {
	var forwarded []byte
	opts := setFieldsOptions("enforce", allContainerFields())
	opts.DenyResponseVerbosity = DenyResponseVerbosityVerbose
	handler := mutationMiddleware(t, opts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	body := `{"Image":"alpine:3.21","user":"root","hostconfig":{"Memory":9223372036854775807,"networkMode":"bridge","SecurityOpt":["seccomp=unconfined"],"restartpolicy":{"Name":"always"},"LogConfig":{"Type":"syslog","Config":{"tag":"x"}}},"networkingconfig":{"endpointsconfig":{"bridge":{},"Agents":{},"agents":{"Aliases":["a"]}}}}`
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1.53/containers/create", strings.NewReader(body)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", rec.Code, rec.Body.String())
	}
	want := `{"HostConfig":{"CgroupParent":"/agents","LogConfig":{"Config":{"max-size":"10m"},"Type":"json-file"},"Memory":9223372036854775807,"NetworkMode":"agents","RestartPolicy":{"MaximumRetryCount":3,"Name":"on-failure"},"SecurityOpt":["no-new-privileges:true"]},"Image":"alpine:3.21","User":"1000:1000","networkingconfig":{"endpointsconfig":{"agents":{"Aliases":["a"]}}}}`
	if string(forwarded) != want {
		t.Fatalf("forwarded body\n got: %s\nwant: %s", forwarded, want)
	}
}

// applyFields runs one set_container_fields rule over body the way the engine
// does, returning the outcome and the resulting document.
func applyFields(t *testing.T, fields ContainerFieldsMutationOptions, body string) (string, map[string]any, error) {
	t.Helper()
	doc, err := parseMutationDocument([]byte(body), mutationMaxNodes(len(body)))
	if err != nil {
		t.Fatalf("parse %s: %v", body, err)
	}
	outcome, err := applySetContainerFields(doc, mutationSurfaceContainerCreate, fields)
	return outcome, doc, err
}

func assertDocument(t *testing.T, doc map[string]any, want string) {
	t.Helper()
	got, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("decode %s: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("decode %s: %v", want, err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("document\n got: %s\nwant: %s", got, want)
	}
}

func TestSetContainerFieldsPerField(t *testing.T) {
	all := allContainerFields()
	hostConfig := func(member string) string { return `{"HostConfig":{` + member + `}}` }
	fields := []struct {
		name   string
		fields ContainerFieldsMutationOptions
		// wrap places a member where the field lives.
		wrap func(member string) string
		key  string
		want string
		// other is a client value that differs from want.
		other string
	}{
		{"user", ContainerFieldsMutationOptions{User: all.User}, func(m string) string { return "{" + m + "}" }, "User", `"1000:1000"`, `"0"`},
		{"network_mode", ContainerFieldsMutationOptions{NetworkMode: all.NetworkMode}, hostConfig, "NetworkMode", `"agents"`, `"host"`},
		{"security_opt", ContainerFieldsMutationOptions{SecurityOpt: all.SecurityOpt}, hostConfig, "SecurityOpt", `["no-new-privileges:true"]`, `["no-new-privileges:true","seccomp=unconfined"]`},
		{"cleared security_opt", ContainerFieldsMutationOptions{SecurityOpt: []string{}}, hostConfig, "SecurityOpt", `[]`, `["seccomp=unconfined"]`},
		{"restart_policy", ContainerFieldsMutationOptions{RestartPolicy: all.RestartPolicy}, hostConfig, "RestartPolicy", `{"Name":"on-failure","MaximumRetryCount":3}`, `{"Name":"always"}`},
		{"log_config", ContainerFieldsMutationOptions{LogConfig: all.LogConfig}, hostConfig, "LogConfig", `{"Type":"json-file","Config":{"max-size":"10m"}}`, `{"Type":"json-file","Config":{"max-size":"10m","max-file":"3"}}`},
		{"cgroup_parent", ContainerFieldsMutationOptions{CgroupParent: all.CgroupParent}, hostConfig, "CgroupParent", `"/agents"`, `"/system"`},
	}
	for _, field := range fields {
		want := field.wrap(`"` + field.key + `":` + field.want)
		cases := []struct{ name, body, outcome string }{
			{"absent", `{}`, mutationOutcomeApplied},
			{"null", field.wrap(`"` + field.key + `":null`), mutationOutcomeApplied},
			{"other value", field.wrap(`"` + field.key + `":` + field.other), mutationOutcomeApplied},
			{"other spelling", field.wrap(`"` + strings.ToUpper(field.key) + `":` + field.other), mutationOutcomeApplied},
			{"already equal", want, mutationOutcomeNoop},
		}
		for _, tc := range cases {
			t.Run(field.name+"/"+tc.name, func(t *testing.T) {
				outcome, doc, err := applyFields(t, field.fields, tc.body)
				if err != nil {
					t.Fatalf("apply: %v", err)
				}
				if outcome != tc.outcome {
					t.Fatalf("outcome = %q, want %q", outcome, tc.outcome)
				}
				assertDocument(t, doc, want)
			})
		}
	}
}

func TestSetContainerFieldsTouchesOnlyConfiguredKeys(t *testing.T) {
	user := "1000"
	_, doc, err := applyFields(t, ContainerFieldsMutationOptions{User: &user}, `{"hostconfig":{"NetworkMode":"bridge"},"NetworkingConfig":{"EndpointsConfig":{"bridge":{}}}}`)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	assertDocument(t, doc, `{"User":"1000","hostconfig":{"NetworkMode":"bridge"},"NetworkingConfig":{"EndpointsConfig":{"bridge":{}}}}`)
}

func TestSetContainerFieldsHostConfigShapes(t *testing.T) {
	network := "agents"
	fields := ContainerFieldsMutationOptions{NetworkMode: &network}
	for _, body := range []string{`{}`, `{"HostConfig":null}`, `{"HOSTCONFIG":null}`, `{"HostConfig":{}}`} {
		t.Run(body, func(t *testing.T) {
			outcome, doc, err := applyFields(t, fields, body)
			if err != nil || outcome != mutationOutcomeApplied {
				t.Fatalf("outcome = %q, err = %v", outcome, err)
			}
			assertDocument(t, doc, `{"HostConfig":{"NetworkMode":"agents"}}`)
		})
	}
	for _, body := range []string{
		`{"HostConfig":[]}`,
		`{"hostconfig":"x"}`,
		`{"HostConfig":1}`,
		`{"NetworkingConfig":[]}`,
		`{"NetworkingConfig":{"EndpointsConfig":[]}}`,
		`{"networkingconfig":{"endpointsconfig":"bridge"}}`,
	} {
		t.Run(body, func(t *testing.T) {
			if _, _, err := applyFields(t, fields, body); err == nil {
				t.Fatal("unusable shape accepted")
			}
		})
	}
}

func TestSetContainerFieldsEndpoints(t *testing.T) {
	network := "agents"
	fields := ContainerFieldsMutationOptions{NetworkMode: &network}
	const forced = `"HostConfig":{"NetworkMode":"agents"}`
	tests := []struct{ name, in, want, outcome string }{
		{"no networking config", ``, ``, mutationOutcomeNoop},
		{"null networking config", `,"NetworkingConfig":null`, `,"NetworkingConfig":null`, mutationOutcomeNoop},
		{"null endpoints", `,"NetworkingConfig":{"EndpointsConfig":null}`, `,"NetworkingConfig":{"EndpointsConfig":null}`, mutationOutcomeNoop},
		{"empty endpoints", `,"NetworkingConfig":{"EndpointsConfig":{}}`, `,"NetworkingConfig":{"EndpointsConfig":{}}`, mutationOutcomeNoop},
		{"matching entry kept whole", `,"NetworkingConfig":{"EndpointsConfig":{"agents":{"Aliases":["a"],"IPAMConfig":{"IPv4Address":"10.0.0.5"}}}}`, `,"NetworkingConfig":{"EndpointsConfig":{"agents":{"Aliases":["a"],"IPAMConfig":{"IPv4Address":"10.0.0.5"}}}}`, mutationOutcomeNoop},
		{"null matching entry", `,"NetworkingConfig":{"EndpointsConfig":{"agents":null}}`, `,"NetworkingConfig":{"EndpointsConfig":{"agents":null}}`, mutationOutcomeNoop},
		{"network id dropped", `,"NetworkingConfig":{"EndpointsConfig":{"agents":{"NetworkID":"other","Aliases":["a"]}}}`, `,"NetworkingConfig":{"EndpointsConfig":{"agents":{"Aliases":["a"]}}}`, mutationOutcomeApplied},
		{"lowercase network id dropped", `,"NetworkingConfig":{"EndpointsConfig":{"agents":{"networkid":"other"}}}`, `,"NetworkingConfig":{"EndpointsConfig":{"agents":{}}}`, mutationOutcomeApplied},
		{"others dropped", `,"NetworkingConfig":{"EndpointsConfig":{"agents":{},"bridge":{},"Agents":{},"agents ":{}}}`, `,"NetworkingConfig":{"EndpointsConfig":{"agents":{}}}`, mutationOutcomeApplied},
		{"nothing left", `,"networkingConfig":{"endpointsconfig":{"bridge":{}}}`, `,"networkingConfig":{"endpointsconfig":{}}`, mutationOutcomeApplied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			outcome, doc, err := applyFields(t, fields, `{`+forced+tc.in+`}`)
			if err != nil || outcome != tc.outcome {
				t.Fatalf("outcome = %q, err = %v, want %q", outcome, err, tc.outcome)
			}
			assertDocument(t, doc, `{`+forced+tc.want+`}`)
		})
	}
}

func TestSetContainerFieldsIgnoresOtherSurfaces(t *testing.T) {
	doc := map[string]any{}
	outcome, err := applySetContainerFields(doc, mutationSurfaceServiceCreate, allContainerFields())
	if err != nil || outcome != mutationOutcomeNoop || len(doc) != 0 {
		t.Fatalf("outcome = %q, err = %v, doc = %v", outcome, err, doc)
	}
}

// serveSetFields sends body through the full filter handler and returns the
// status, the bytes the daemon received and the recorded rule outcomes.
func serveSetFields(t *testing.T, opts Options, body string) (int, string, []logging.MutationRuleOutcome) {
	t.Helper()
	var forwarded []byte
	handler := mutationMiddleware(t, opts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodPost, "/v1.53/containers/create", strings.NewReader(body))
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var trace []logging.MutationRuleOutcome
	if meta.Mutation != nil {
		trace = append(trace, meta.Mutation.Rules...)
	}
	return rec.Code, string(forwarded), trace
}

func TestSetContainerFieldsModes(t *testing.T) {
	const other = `{"Image":"alpine:3.21","User":"root"}`
	const equal = `{"Image":"alpine:3.21","User":"1000:1000"}`
	user := "1000:1000"
	fields := ContainerFieldsMutationOptions{User: &user}
	tests := []struct{ mode, body, forwarded, outcome string }{
		{"enforce", other, equal, mutationOutcomeApplied},
		{"enforce", equal, equal, mutationOutcomeNoop},
		{"warn", other, other, mutationOutcomeWouldApply},
		{"warn", equal, equal, mutationOutcomeWouldNoop},
		{"audit", other, other, mutationOutcomeWouldApply},
		{"audit", equal, equal, mutationOutcomeWouldNoop},
	}
	for _, tc := range tests {
		t.Run(tc.mode+" "+tc.body, func(t *testing.T) {
			status, forwarded, trace := serveSetFields(t, setFieldsOptions(tc.mode, fields), tc.body)
			if status != http.StatusNoContent || forwarded != tc.forwarded {
				t.Fatalf("status = %d, forwarded = %s, want %s", status, forwarded, tc.forwarded)
			}
			if len(trace) != 1 || trace[0].Outcome != tc.outcome || trace[0].Type != "set_container_fields" {
				t.Fatalf("trace = %+v, want outcome %q", trace, tc.outcome)
			}
		})
	}
}

func TestSetContainerFieldsRefusesUnusableShape(t *testing.T) {
	network := "agents"
	for _, body := range []string{
		`{"Image":"alpine:3.21","HostConfig":[]}`,
		`{"Image":"alpine:3.21","User":"a","User":"b"}`,
		`{"Image":"alpine:3.21","User":"a","user":"b"}`,
		`{"Image":"alpine:3.21","HostConfig":{},"hostconfig":{}}`,
		`{"Image":"alpine:3.21","HostConfig":{"NetworkMode":"a","networkmode":"b"}}`,
	} {
		t.Run(body, func(t *testing.T) {
			status, forwarded, _ := serveSetFields(t, setFieldsOptions("enforce", ContainerFieldsMutationOptions{NetworkMode: &network}), body)
			if status != http.StatusBadRequest || forwarded != "" {
				t.Fatalf("status = %d, forwarded = %q, want 400 and nothing", status, forwarded)
			}
		})
	}
}

// A forced value gets the same checks a client-written one does.
func TestSetContainerFieldsForcedValueIsInspected(t *testing.T) {
	host := "host"
	opts := setFieldsOptions("enforce", ContainerFieldsMutationOptions{NetworkMode: &host})
	status, forwarded, _ := serveSetFields(t, opts, `{"Image":"alpine:3.21"}`)
	if status != http.StatusForbidden || forwarded != "" {
		t.Fatalf("status = %d, forwarded = %q, want 403 without allow_host_network", status, forwarded)
	}
	opts.ContainerCreate.AllowHostNetwork = true
	if status, _, _ := serveSetFields(t, opts, `{"Image":"alpine:3.21"}`); status != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 with allow_host_network", status)
	}
}

// cgroup_parent is refused from a client, so the gate has to accept exactly the
// value an enforce rule writes and nothing else.
func TestSetContainerFieldsCgroupParentGate(t *testing.T) {
	cgroup := "/agents"
	fields := ContainerFieldsMutationOptions{CgroupParent: &cgroup}
	user := "1000"
	tests := []struct {
		name, mode string
		fields     ContainerFieldsMutationOptions
		body       string
		status     int
	}{
		{"forced over another", "enforce", fields, `{"Image":"a","HostConfig":{"CgroupParent":"/system"}}`, http.StatusNoContent},
		{"forced over nothing", "enforce", fields, `{"Image":"a"}`, http.StatusNoContent},
		{"warn grants nothing", "warn", fields, `{"Image":"a","HostConfig":{"CgroupParent":"/agents"}}`, http.StatusForbidden},
		{"audit grants nothing", "audit", fields, `{"Image":"a","HostConfig":{"CgroupParent":"/agents"}}`, http.StatusForbidden},
		{"rule without cgroup_parent", "enforce", ContainerFieldsMutationOptions{User: &user}, `{"Image":"a","HostConfig":{"CgroupParent":"/agents"}}`, http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if status, _, _ := serveSetFields(t, setFieldsOptions(tc.mode, tc.fields), tc.body); status != tc.status {
				t.Fatalf("status = %d, want %d", status, tc.status)
			}
		})
	}
}
