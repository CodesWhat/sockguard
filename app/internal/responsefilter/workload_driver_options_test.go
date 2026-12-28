package responsefilter

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestWorkloadDriverOptionsRedaction(t *testing.T) {
	t.Parallel()

	const mounts = `"Mounts":[{"Type":"volume","Source":"sample","Target":"/data","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"device":"/srv/sample","type":"demo"}}}}]`
	const container = `{"HostConfig":{` + mounts + `,"LogConfig":{"Type":"demo","Config":{"syslog-address":"container-address"}}}}`
	const taskSpec = `{"ContainerSpec":{` + mounts + `},"LogDriver":{"Name":"demo","Options":{"syslog-address":"task-address"}}}`
	const serviceSpec = `{"TaskTemplate":` + taskSpec + `}`
	const service = `{"Spec":` + serviceSpec + `,"PreviousSpec":` + serviceSpec + `}`
	const task = `{"Spec":` + taskSpec + `}`

	for _, route := range []struct {
		name  string
		path  string
		body  string
		swarm bool
	}{
		{"container inspect", "/v1.45/containers/sample/json", container, false},
		{"service inspect", "/services/sample", service, true},
		{"service list", "/services", "[" + service + "]", true},
		{"task inspect", "/tasks/sample", task, true},
		{"task list", "/tasks", "[" + task + "]", true},
	} {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()
			for _, flags := range []struct {
				name    string
				options Options
			}{
				{"off", Options{}},
				{"unrelated", Options{RedactNetworkTopology: true}},
				{"mount paths", Options{RedactMountPaths: true}},
				{"sensitive data", Options{RedactSensitiveData: true}},
			} {
				t.Run(flags.name, func(t *testing.T) {
					t.Parallel()
					wantBody := route.body
					if flags.options.RedactMountPaths || flags.options.RedactSensitiveData {
						wantBody = strings.ReplaceAll(wantBody, `"device":"/srv/sample","type":"demo"`, `"device":"<redacted>","type":"<redacted>"`)
					}
					if route.swarm && flags.options.RedactMountPaths {
						wantBody = strings.ReplaceAll(wantBody, `"Source":"sample"`, `"Source":"<redacted>"`)
					}
					if flags.options.RedactSensitiveData {
						wantBody = strings.NewReplacer("container-address", "<redacted>", "task-address", "<redacted>").Replace(wantBody)
					}

					resp := newResponseForTest(t, http.MethodGet, route.path, route.body)
					if err := New(flags.options).ModifyResponse(resp); err != nil {
						t.Fatal(err)
					}
					var got, want any
					if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal([]byte(wantBody), &want); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, want) {
						t.Errorf("response = %#v, want %#v", got, want)
					}
				})
			}
		})
	}
}

func TestWorkloadDriverOptionsShapes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name       string
		path       string
		body       string
		wantReject bool
	}{
		{"missing and null", "/containers/sample/json", `{"HostConfig":{"Mounts":[{"VolumeOptions":null},{"VolumeOptions":{"DriverConfig":{"Options":null}}}],"LogConfig":{}}}`, false},
		{"null task logging options", "/tasks/sample", `{"Spec":{"LogDriver":{"Options":null}}}`, false},
		{"volume options array", "/containers/sample/json", `{"HostConfig":{"Mounts":[{"VolumeOptions":{"DriverConfig":{"Options":[]}}}]}}`, true},
		{"container logging config array", "/containers/sample/json", `{"HostConfig":{"LogConfig":{"Config":[]}}}`, true},
		{"previous service driver array", "/services/sample", `{"PreviousSpec":{"TaskTemplate":{"LogDriver":[]}}}`, true},
		{"task logging options array", "/tasks/sample", `{"Spec":{"LogDriver":{"Options":[]}}}`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, test.path, test.body)
			err := New(Options{RedactSensitiveData: true}).ModifyResponse(resp)
			if test.wantReject {
				if !errors.Is(err, ErrResponseRejected) {
					t.Errorf("ModifyResponse error = %v, want %v", err, ErrResponseRejected)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
