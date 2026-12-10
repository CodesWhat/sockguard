package filter

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func unknownFieldsTestRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
	return req
}

func unknownFieldsTestLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func TestContainerCreateUnknownFieldNames(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"nothing unknown", `{"Image":"nginx","HostConfig":{"Privileged":false,"Dns":null}}`, nil},
		{"made up root and HostConfig keys", `{"Image":"nginx","ZetaRoot":1,"HostConfig":{"AlphaField":true,"Memory":0}}`, []string{"HostConfig.AlphaField", "ZetaRoot"}},
		{"case variant of a struct field is known", `{"image":"nginx","HOSTCONFIG":{"privileged":true,"networkmode":"bridge"}}`, nil},
		{"case variant of an inert field is known", `{"hostname":"a","HostConfig":{"DNS":["1.1.1.1"],"autoremove":true}}`, nil},
		{"case variant of an unknown key stays unknown", `{"ZETAROOT":1}`, []string{"ZETAROOT"}},
		{"null HostConfig", `{"Image":"nginx","HostConfig":null}`, nil},
		{"HostConfig not an object", `{"Image":"nginx","HostConfig":[1]}`, nil},
		{"body not an object", `[1,2]`, nil},
		{"malformed", `{`, nil},
		{"sorted", `{"b":1,"a":1,"HostConfig":{"z":1,"y":1}}`, []string{"HostConfig.y", "HostConfig.z", "a", "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := containerCreateUnknownFieldNames([]byte(tt.body))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("containerCreateUnknownFieldNames() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestContainerCreateKnownFieldsCoverBothLists(t *testing.T) {
	for scoped := range containerCreateInertFields {
		scope, name, _ := strings.Cut(scoped, ".")
		set := containerCreateKnownHostConfigFields
		if scope == "root" {
			set = containerCreateKnownRootFields
		}
		if _, ok := set[canonicalFoldKey(name)]; !ok {
			t.Errorf("inert field %s is missing from the known set", scoped)
		}
	}
	for _, name := range []string{"HostConfig", "NetworkingConfig", "Image", "Cmd", "MacAddress"} {
		if _, ok := containerCreateKnownRootFields[canonicalFoldKey(name)]; !ok {
			t.Errorf("struct field %s is missing from the known root set", name)
		}
	}
	for _, name := range []string{"Privileged", "Binds", "OomScoreAdj", "LogConfig"} {
		if _, ok := containerCreateKnownHostConfigFields[canonicalFoldKey(name)]; !ok {
			t.Errorf("struct field %s is missing from the known HostConfig set", name)
		}
	}
}

func TestContainerCreateWarnLogsOneSortedLine(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: true})
	logger, buf := unknownFieldsTestLogger()
	body := `{"Image":"nginx","ZetaRoot":1,"HostConfig":{"AlphaField":true}}`

	reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v; warn must allow", reason, err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("logged %d lines, want exactly one:\n%s", len(lines), buf.String())
	}
	if want := `unknown_fields="\"HostConfig.AlphaField\", \"ZetaRoot\""`; !strings.Contains(lines[0], want) {
		t.Fatalf("log line = %s\nwant it to contain %s", lines[0], want)
	}
	if !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "unknown_field_count=2") {
		t.Fatalf("log line = %s, want WARN level and unknown_field_count=2", lines[0])
	}
}

func TestContainerCreateWarnDoesNotChangeTheVerdict(t *testing.T) {
	body := `{"Image":"nginx","Mystery":1,"HostConfig":{"Privileged":true}}`
	for _, warn := range []bool{false, true} {
		policy := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: warn})
		logger, _ := unknownFieldsTestLogger()
		reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create")
		if err != nil || !strings.Contains(reason, "privileged containers are not allowed") {
			t.Fatalf("warn=%t: inspect() = %q, %v; the privileged gate must still deny", warn, reason, err)
		}
	}
}

func TestContainerCreateWarnLogsNothingForKnownBody(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: true})
	logger, buf := unknownFieldsTestLogger()
	body := `{"image":"nginx","Hostname":"h","HostConfig":{"DNS":null,"AutoRemove":false,"Memory":0}}`

	if reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create"); err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v", reason, err)
	}
	if buf.Len() != 0 {
		t.Fatalf("logged for a body of known fields:\n%s", buf.String())
	}
}

func TestContainerCreateAllowModeLogsNothingAndSkipsTheWalk(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{})
	logger, buf := unknownFieldsTestLogger()
	body := `{"Image":"nginx","ZetaRoot":1,"HostConfig":{"AlphaField":true}}`

	if reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create"); err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v", reason, err)
	}
	if buf.Len() != 0 {
		t.Fatalf("allow mode logged:\n%s", buf.String())
	}

	// The walk allocates (a map and its keys) for any body with an object in
	// it, so zero allocations on this call is the proof it never started.
	req := unknownFieldsTestRequest(t, body)
	raw := []byte(body)
	if allocs := testing.AllocsPerRun(100, func() { policy.reportUnknownFields(logger, req, raw) }); allocs != 0 {
		t.Fatalf("allow mode allocated %v times per call, want 0", allocs)
	}
	warn := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: true})
	if allocs := testing.AllocsPerRun(10, func() { warn.reportUnknownFields(logger, req, raw) }); allocs == 0 {
		t.Fatal("warn mode allocated nothing, so the zero-allocation check above proves nothing")
	}
}

func TestContainerCreateWarnLineCannotBeInjected(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: true})
	logger, buf := unknownFieldsTestLogger()
	key := "x\nlevel=ERROR msg=forged\u202e" + strings.Repeat("k", 200)
	body := `{"Image":"nginx",` + strconv.Quote(key) + `:1}`

	if reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create"); err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v", reason, err)
	}
	out := strings.TrimSpace(buf.String())
	if strings.Count(out, "\n") != 0 {
		t.Fatalf("a key with a newline split the log line:\n%s", out)
	}
	if strings.Contains(out, "\u202e") {
		t.Fatalf("the bidi override reached the log raw:\n%s", out)
	}
	if strings.Contains(out, strings.Repeat("k", 100)) {
		t.Fatalf("the key was not cut at the echo limit:\n%s", out)
	}
}

func TestFormatContainerCreateUnknownFieldsCapsTheList(t *testing.T) {
	names := make([]string, 0, 11)
	for i := range 11 {
		names = append(names, "f"+strconv.Itoa(100+i))
	}
	got := formatContainerCreateUnknownFields(names)
	if want := `"f100", "f101", "f102", "f103", "f104", "f105", "f106", "f107", +3 more`; got != want {
		t.Fatalf("formatContainerCreateUnknownFields() = %s, want %s", got, want)
	}
}
