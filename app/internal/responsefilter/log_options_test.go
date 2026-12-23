package responsefilter

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"testing"
)

func TestLogOptionRedaction(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		config string
		want   string
	}{
		{"local rotation", `{"max-file":"3","max-size":"10m"}`, `{"max-file":"3","max-size":"10m"}`},
		{"delivery and metadata", `{"mode":"non-blocking","max-buffer-size":"4m","compress":"true","tag":"{{.Name}}","labels":"team","env-regex":"^APP_"}`,
			`{"mode":"non-blocking","max-buffer-size":"4m","compress":"true","tag":"{{.Name}}","labels":"team","env-regex":"^APP_"}`},
		{"splunk token", `{"splunk-token":"secret-value"}`, `{"splunk-token":"<redacted>"}`},
		{"syslog address", `{"syslog-address":"tcp://10.0.0.5:514"}`, `{"syslog-address":"<redacted>"}`},
		{"gelf address", `{"gelf-address":"udp://10.0.0.5:12201"}`, `{"gelf-address":"<redacted>"}`},
		{"loki url", `{"loki-url":"https://user:pass@loki.example/push"}`, `{"loki-url":"<redacted>"}`},
		{"podman path", `{"path":"/var/log/app.log"}`, `{"path":"<redacted>"}`},
		{"unknown key", `{"something-else":"value"}`, `{"something-else":"<redacted>"}`},
		{"different case", `{"Max-Size":"10m"}`, `{"Max-Size":"<redacted>"}`},
		{"non-string values", `{"max-size":10,"max-file":{"n":"3"},"compress":null}`, `{"max-size":"<redacted>","max-file":"<redacted>","compress":"<redacted>"}`},
		{"mixed", `{"max-size":"10m","fluentd-address":"10.0.0.5:24224","fluentd-async":"true","awslogs-region":"us-east-1"}`,
			`{"max-size":"10m","fluentd-address":"<redacted>","fluentd-async":"true","awslogs-region":"<redacted>"}`},
		{"empty", `{}`, `{}`},
		{"null", `null`, `null`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			for _, shape := range []struct {
				path string
				wrap func(string) string
			}{
				{"/v1.53/containers/sample/json", func(c string) string { return `{"HostConfig":{"LogConfig":{"Type":"local","Config":` + c + `}}}` }},
				{"/libpod/containers/sample/json", func(c string) string { return `{"HostConfig":{"LogConfig":{"Type":"local","Config":` + c + `}}}` }},
				{"/services/sample", func(c string) string {
					return `{"Spec":{"TaskTemplate":{"LogDriver":{"Name":"local","Options":` + c + `}}},"PreviousSpec":{"TaskTemplate":{"LogDriver":{"Name":"local","Options":` + c + `}}}}`
				}},
				{"/tasks/sample", func(c string) string { return `{"Spec":{"LogDriver":{"Name":"local","Options":` + c + `}}}` }},
			} {
				got := redactSensitiveForTest(t, shape.path, shape.wrap(test.config))
				assertSameJSONForTest(t, shape.path, got, shape.wrap(test.want))
			}
		})
	}
}

// A volume or secret driver option that shares a log option's name is not a log
// option and stays redacted.
func TestLogOptionNamesDoNotOpenOtherDriverOptions(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ path, body, want string }{
		{"/containers/sample/json",
			`{"HostConfig":{"Mounts":[{"VolumeOptions":{"DriverConfig":{"Options":{"max-size":"10m","tag":"x"}}}}]}}`,
			`{"HostConfig":{"Mounts":[{"VolumeOptions":{"DriverConfig":{"Options":{"max-size":"<redacted>","tag":"<redacted>"}}}}]}}`},
		{"/volumes/sample", `{"Options":{"mode":"rw","env":"x"}}`, `{"Options":{"mode":"<redacted>","env":"<redacted>"}}`},
		{"/secrets/sample", `{"Spec":{"Driver":{"Options":{"max-file":"3"}}}}`, `{"Spec":{"Driver":{"Options":{"max-file":"<redacted>"}}}}`},
	} {
		assertSameJSONForTest(t, test.path, redactSensitiveForTest(t, test.path, test.body), test.want)
	}
}

func redactSensitiveForTest(t *testing.T, path, body string) []byte {
	t.Helper()
	resp := newResponseForTest(t, http.MethodGet, path, body)
	if err := New(Options{RedactSensitiveData: true}).ModifyResponse(resp); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: read body: %v", path, err)
	}
	return got
}

func assertSameJSONForTest(t *testing.T, path string, got []byte, want string) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("%s: decode got: %v", path, err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("%s: decode want: %v", path, err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Errorf("%s: response = %s, want %s", path, got, want)
	}
}
