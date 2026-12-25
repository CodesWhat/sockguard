package approvals

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// Clients built on dockerode repeat the create body in the query string, so
// the values hidden in the body must be hidden there too.
func TestRenderHidesEnvValuesInTheQuery(t *testing.T) {
	const secret = "fixture-private-value"
	envList := "Image=nginx&Env=" + url.QueryEscape("A="+secret) + "&Env=" + url.QueryEscape("B="+secret+"=x") + "&Env=INHERITED"

	for _, tc := range []struct {
		name  string
		path  string
		query string
		want  []string
	}{
		{"container create", "/containers/create", envList, []string{`"Image" = "nginx"`, `"Env" = "A=<hidden>"`, `"Env" = "B=<hidden>"`, `"Env" = "INHERITED"`}},
		{"versioned path and lower case", "/v1.55/containers/create", "env=" + url.QueryEscape("A="+secret), []string{`"env" = "A=<hidden>"`}},
		{"exec create", "/containers/abc/exec", envList, []string{`"Env" = "A=<hidden>"`}},
		{"libpod map", "/libpod/containers/create", "env=" + url.QueryEscape(`{"A":"`+secret+`"}`), []string{`"env" = "<hidden>"`}},
		{"versioned commit", "/v1.45/commit", "container=abc&changes=USER+root&" + envList, []string{`"container" = "abc"`, `"changes" = "USER root"`, `"Env" = "A=<hidden>"`}},
		{"libpod commit", "/libpod/commit", envList, []string{`"Env" = "A=<hidden>"`}},
		{"json list", "/containers/create", "Env=" + url.QueryEscape(` ["A=`+secret+`"]`), []string{`"Env" = "<hidden>"`}},
		{"service create", "/services/create", "Name=web&TaskTemplate=" + url.QueryEscape(`{"ContainerSpec":{"Env":["A=`+secret+`"]}}`), []string{`"Name" = "web"`, `"TaskTemplate" = "<hidden>"`}},
		{"service update", "/services/abc/update", "version=7&TaskTemplate=" + url.QueryEscape(`{"ContainerSpec":{"Env":["A=`+secret+`"]}}`), []string{`"version" = "7"`, `"TaskTemplate" = "<hidden>"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Render(renderInput(tc.path, tc.query, ""))
			if err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			if strings.Contains(string(out.Text), secret) {
				t.Errorf("rendering shows an env value:\n%s", out.Text)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(out.Text), want) {
					t.Errorf("rendering is missing %s:\n%s", want, out.Text)
				}
			}
		})
	}
}

// Elsewhere these keys aren't a copy of a create body, so the operator sees
// the value.
func TestRenderShowsEnvNamedQueryKeysOnOtherRoutes(t *testing.T) {
	for _, path := range []string{"/build", "/containers/abc/start", "/containers/abc/update", "/images/create"} {
		out, err := Render(renderInput(path, "env=A%3Dvisible&TaskTemplate=shown", ""))
		if err != nil {
			t.Fatalf("Render(%s) error = %v", path, err)
		}
		for _, want := range []string{`"env" = "A=visible"`, `"TaskTemplate" = "shown"`} {
			if !strings.Contains(string(out.Text), want) {
				t.Errorf("%s rendering is missing %s:\n%s", path, want, out.Text)
			}
		}
	}
}

// Hiding a value must not let an oversized one through.
func TestRenderStillRefusesAnOversizedHiddenQueryValue(t *testing.T) {
	_, err := Render(renderInput("/containers/create", "Env=A%3D"+strings.Repeat("x", MaxRenderValueBytes+1), ""))
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonValueTooLong {
		t.Fatalf("err = %v, want %s", err, ReasonValueTooLong)
	}
}
