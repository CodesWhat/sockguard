package approvals

import (
	"net/url"
	"strings"
	"testing"
)

func TestRenderHidesLogOptionValues(t *testing.T) {
	const secret = "fixture-private-value"
	options := `{"splunk-token":"` + secret + `","logentries-token":"` + secret + `","Max-File":"` + secret + `","awslogs-region":"eu-west-1","max-size":"10m"}`
	want := []string{
		`["splunk-token"] = "<hidden>"`,
		`["logentries-token"] = "<hidden>"`,
		`["Max-File"] = "<hidden>"`,
		`["awslogs-region"] = "eu-west-1"`,
		`["max-size"] = "10m"`,
	}
	for _, tc := range []struct{ name, path, body string }{
		{"container create", "/containers/create", `{"HostConfig":{"LogConfig":{"Type":"splunk","Config":` + options + `}}}`},
		{"folded keys", "/containers/create", `{"hostconfig":{"LOGCONFIG":{"config":` + options + `}}}`},
		{"service create", "/services/create", `{"TaskTemplate":{"LogDriver":{"Name":"splunk","Options":` + options + `}}}`},
		{"libpod create", "/libpod/containers/create", `{"log_configuration":{"driver":"splunk","options":` + options + `}}`},
		{"swarm init", "/swarm/init", `{"Spec":{"TaskDefaults":{"LogDriver":{"Options":` + options + `}}}}`},
		{"swarm update", "/swarm/update", `{"TaskDefaults":{"LogDriver":{"Options":` + options + `}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, text := renderText(t, tc.path, tc.body)
			if strings.Contains(text, secret) {
				t.Errorf("rendering shows a log option value:\n%s", text)
			}
			for _, w := range want {
				if !strings.Contains(text, w) {
					t.Errorf("rendering is missing %s:\n%s", w, text)
				}
			}
		})
	}
}

// Anything that isn't a string under a recognized name is hidden too, as is an
// options value that isn't an object.
func TestRenderHidesMalformedLogOptions(t *testing.T) {
	const secret = "fixture-private-value"
	for _, config := range []string{
		`"` + secret + `"`,
		`["` + secret + `"]`,
		`{"tag":{"a":"` + secret + `"}}`,
		`{"splunk-url":["` + secret + `"]}`,
		`{"splunk-token":{"a":["` + secret + `"]}}`,
		`{"splunk-token":8675309}`,
	} {
		_, text := renderText(t, "/containers/create", `{"HostConfig":{"LogConfig":{"Config":`+config+`}}}`)
		if strings.Contains(text, secret) || strings.Contains(text, "8675309") {
			t.Errorf("%s: rendering shows a log option value:\n%s", config, text)
		}
	}
}

func TestRenderShowsOptionsOutsideLogPositions(t *testing.T) {
	_, text := renderText(t, "/volumes/create", `{"Options":{"o":"bind"},"Labels":{"Config":"shown"}}`)
	for _, want := range []string{`Options.o = "bind"`, `Labels.Config = "shown"`} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering is missing %s:\n%s", want, text)
		}
	}
}

func TestRenderLogAddresses(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"tcp://10.0.0.5:514", "tcp://10.0.0.5:514"},
		{"unix:///var/run/fluent.sock", "unix:///var/run/fluent.sock"},
		{"fluent.internal:24224", "fluent.internal:24224"},
		{"[::1]:12201", "[::1]:12201"},
		{"https://logs.example/services/collector", "https://logs.example/services/collector"},
		{"https://user:pw@logs.example:8088/in", "https://<hidden>@logs.example:8088/in"},
		{"https://pw@logs.example", "https://<hidden>@logs.example"},
		{"https://logs.example/in?key=pw&pw&a=b=pw", "https://logs.example/in?key=<hidden>&<hidden>&a=<hidden>"},
		{"https://logs.example/in#pw", "https://logs.example/in#<hidden>"},
		{"user:pw@logs.example:514", "<hidden>"},
		{"//user:pw@logs.example", "<hidden>"},
		{"logs.example:514?key=pw", "<hidden>"},
		{"https:user:pw", "<hidden>"},
		{"https://user:pw/x@logs.example", "<hidden>"},
		{"https://user:12/pw@logs.example", "<hidden>"},
		{"https://user:12?pw@logs.example", "<hidden>"},
		{"https://user:12#pw@logs.example", "<hidden>"},
		{"https://a@logs.example/pw@b", "<hidden>"},
		{"https://logs.example/%zz", "<hidden>"},
		{"://pw", "<hidden>"},
	} {
		_, text := renderText(t, "/containers/create", `{"HostConfig":{"LogConfig":{"Config":{"syslog-address":"`+tc.in+`"}}}}`)
		want := `HostConfig.LogConfig.Config["syslog-address"] = "` + tc.want + `"` + "\n"
		if !strings.Contains(text, want) {
			t.Errorf("%q: rendering is missing %s:\n%s", tc.in, want, text)
		}
	}
}

// The digest an approver echoes back must not confirm a guess at a hidden value.
func TestRenderDigestIgnoresHiddenLogValues(t *testing.T) {
	render := func(secret string) string {
		got, _ := renderText(t, "/containers/create",
			`{"HostConfig":{"LogConfig":{"Config":{"splunk-token":"`+secret+`","splunk-url":"https://h/?k=`+secret+`"}}}}`)
		return got.Digest()
	}
	if render("aaaa") != render("bbbb") {
		t.Error("the digest depends on a hidden value")
	}
}

// Clients built on dockerode repeat the create body in the query string.
func TestRenderHidesLogOptionsInTheQuery(t *testing.T) {
	const secret = "fixture-private-value"
	config := `{"LogConfig":{"Config":{"splunk-token":"` + secret + `"}}}`
	for _, tc := range []struct{ path, key, value, want string }{
		{"/containers/create", "HostConfig", config, `"HostConfig" = "<hidden>"`},
		{"/containers/create", "hostconfig", `{"logconfig":"` + secret + `"}`, `"hostconfig" = "<hidden>"`},
		{"/containers/create", "HostConfig", `{"LogConfig":` + secret, `"HostConfig" = "<hidden>"`},
		{"/containers/create", "HostConfig", `{} ` + config, `"HostConfig" = "<hidden>"`},
		{"/libpod/containers/create", "log_configuration", `{"options":{"splunk-token":"` + secret + `"}}`, `"log_configuration" = "<hidden>"`},
		{"/containers/create", "HostConfig", `{"Memory":1}`, `"HostConfig" = "{\"Memory\":1}"`},
	} {
		out, err := Render(renderInput(tc.path, tc.key+"="+url.QueryEscape(tc.value), ""))
		if err != nil {
			t.Fatalf("Render(%s) error = %v", tc.value, err)
		}
		text := string(out.Text)
		if strings.Contains(text, secret) || !strings.Contains(text, tc.want) {
			t.Errorf("%s: want %s and no secret:\n%s", tc.value, tc.want, text)
		}
	}
}
