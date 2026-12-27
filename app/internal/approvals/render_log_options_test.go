package approvals

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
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

// renderLogOption renders a container create with one log option.
func renderLogOption(t *testing.T, name, value string) (string, error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"HostConfig": map[string]any{"LogConfig": map[string]any{"Config": map[string]string{name: value}}}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(renderInput("/containers/create", "", string(body)))
	return string(out.Text), err
}

func assertUnshowable(t *testing.T, err error, secret string) {
	t.Helper()
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonUnshowableAddress {
		t.Errorf("err = %v, want %s", err, ReasonUnshowableAddress)
		return
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("the refusal repeats the value: %v", err)
	}
}

func TestRenderLogAddresses(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"syslog-address", "tcp://10.0.0.5:514", "tcp://10.0.0.5:514"},
		{"syslog-address", "", ""},
		{"syslog-address", "unix:///var/run/fluent.sock", "unix:///var/run/fluent.sock"},
		{"gelf-address", "fluent.internal:24224", "fluent.internal:24224"},
		{"gelf-address", "[::1]:12201", "[::1]:12201"},
		{"splunk-url", "https://logs.example/services/collector", "https://logs.example/services/collector"},
		{"splunk-url", "https://user:pw@logs.example:8088/in", "https://<hidden>@logs.example:8088/in"},
		{"splunk-url", "https://pw@logs.example", "https://<hidden>@logs.example"},
		{"loki-url", "https://logs.example/in?key=pw&pw&a=b=pw", "https://logs.example/in?key=<hidden>&<hidden>&a=<hidden>"},
		{"loki-url", "https://logs.example/in?c2VjcmV0cA==&c2VjcmV0cHc=&=", "https://logs.example/in?<hidden>&<hidden>&<hidden>"},
		{"loki-proxy-url", "http://user:pw@proxy.example:3128", "http://<hidden>@proxy.example:3128"},
		{"awslogs-endpoint", "https://logs.example/in#pw", "https://logs.example/in#<hidden>"},
		{"Syslog-Address", "tcp://10.0.0.5:514", "tcp://10.0.0.5:514"},
		{" GELF-ADDRESS ", "udp://user:pw@10.0.0.5:12201", "udp://<hidden>@10.0.0.5:12201"},
		// dockerd adds tcp:// to a fluentd address with no scheme.
		{"fluentd-address", "fluent.internal:24224", "fluent.internal:24224"},
		{"fluentd-address", "evil.example:24224?x", "evil.example:24224?<hidden>"},
		{"fluentd-address", "x@evil.example:24224", "<hidden>@evil.example:24224"},
		{"fluentd-address", "tls://x@evil.example:24224", "tls://<hidden>@evil.example:24224"},
		// dockerd appends the credentials endpoint to http://169.254.170.2.
		{"awslogs-credentials-endpoint", "/v2/credentials/pw?k=pw", "http://169.254.170.2/<hidden>?k=<hidden>"},
		{"awslogs-credentials-endpoint", "@evil.example/pw", "http://<hidden>@evil.example/<hidden>"},
		{"awslogs-credentials-endpoint", ".evil.example:81/pw", "http://169.254.170.2.evil.example:81/<hidden>"},
		{"awslogs-credentials-endpoint", "a.evil.example://pw", "http://169.254.170.2a.evil.example:/<hidden>"},
		{"awslogs-credentials-endpoint", "/pw#pw", "http://169.254.170.2/<hidden>#<hidden>"},
		// A full URL is appended too, so this is not the host it names.
		{"awslogs-credentials-endpoint", "http://creds.example/", "http://169.254.170.2http:/<hidden>"},
	} {
		text, err := renderLogOption(t, tc.name, tc.in)
		if err != nil {
			t.Errorf("%s=%q: Render() error = %v", tc.name, tc.in, err)
			continue
		}
		want := "HostConfig.LogConfig.Config[" + strconv.QuoteToASCII(tc.name) + "] = " + strconv.QuoteToASCII(tc.want) + "\n"
		if !strings.Contains(text, want) {
			t.Errorf("%s=%q: rendering is missing %s:\n%s", tc.name, tc.in, want, text)
		}
	}
}

// An address that can't be taken apart refuses the whole request: hiding it
// would ask an operator to approve an unseen destination.
func TestRenderRefusesUnshowableLogAddresses(t *testing.T) {
	for _, tc := range []struct{ name, in string }{
		{"gelf-address", "udp://evil.example:12201/@"},
		{"syslog-address", "tcp://evil.example:514/@"},
		{"syslog-address", "user:pw@logs.example:514"},
		{"syslog-address", "//user:pw@logs.example"},
		{"syslog-address", "logs.example:514?key=pw"},
		{"syslog-address", "https:user:pw"},
		{"syslog-address", "https://user:pw/x@logs.example"},
		{"syslog-address", "https://user:12/pw@logs.example"},
		{"syslog-address", "https://user:12?pw@logs.example"},
		{"syslog-address", "https://user:12#pw@logs.example"},
		{"syslog-address", "https://a@logs.example/pw@b"},
		{"syslog-address", "https://logs.example/%zz-pw"},
		{"syslog-address", "://pw"},
		{"Syslog-Address", "://pw"},
		{"loki-proxy-url", "pw@proxy.example"},
		{"fluentd-address", "user:pw@evil.example:24224/@"},
		{"awslogs-credentials-endpoint", "/pw@evil.example"},
		{"awslogs-credentials-endpoint", "https://user:pw@creds.example/x"},
		// Podman cuts at the first =, so part of the address is in the name.
		{"syslog-address=tcp://trusted.example", ":pw@evil.example"},
		{"gelf-address=udp://evil.example:12201", ""},
	} {
		_, err := renderLogOption(t, tc.name, tc.in)
		assertUnshowable(t, err, "pw")
	}
}

// Podman's compat create reads option names lowercased and cut at the first =:
// "driver" replaces the driver and "path" sets the host log file.
func TestRenderShowsPodmanDriverAndPathOptions(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"driver", "k8s-file"},
		{"Driver", "k8s-file"},
		{" PATH ", "/var/log/x.log"},
		// The name is listed whole and the rest of the value with it.
		{"driver=k8s-file", "tail"},
		{"path=/var/log/x", "y"},
	} {
		text, err := renderLogOption(t, tc.name, tc.value)
		if err != nil {
			t.Errorf("%s: Render() error = %v", tc.name, err)
			continue
		}
		want := "HostConfig.LogConfig.Config[" + strconv.QuoteToASCII(tc.name) + "] = " + strconv.QuoteToASCII(tc.value) + "\n"
		// A key that is a plain word is listed without brackets.
		if tc.name == "driver" || tc.name == "Driver" {
			want = "HostConfig.LogConfig.Config." + tc.name + " = " + strconv.QuoteToASCII(tc.value) + "\n"
		}
		if !strings.Contains(text, want) {
			t.Errorf("rendering is missing %s:\n%s", want, text)
		}
	}
}

// Podman's play/kube takes the same options as repeated key=value pairs.
func TestRenderPlayKubeLogOptions(t *testing.T) {
	for _, path := range []string{"/libpod/play/kube", "/libpod/kube/play"} {
		for _, key := range []string{"logOptions", "LOGOPTIONS"} {
			query := url.Values{key: {
				"splunk-token=pw", "max-size=10m", "Path=/var/log/x", "driver=k8s-file",
				"Syslog-Address=tcp://user:pw@10.0.0.5:514", "fluentd-address=evil.example:24224?pw", "no-equals",
			}}.Encode()
			out, err := Render(renderInput(path, query, ""))
			if err != nil {
				t.Fatalf("Render(%s) error = %v", path, err)
			}
			text := string(out.Text)
			if strings.Contains(text, "pw") {
				t.Errorf("%s shows a secret:\n%s", path, text)
			}
			for _, want := range []string{
				"splunk-token=<hidden>", "max-size=10m", "Path=/var/log/x", "driver=k8s-file",
				"Syslog-Address=tcp://<hidden>@10.0.0.5:514", "fluentd-address=evil.example:24224?<hidden>", "no-equals",
			} {
				line := strconv.QuoteToASCII(key) + " = " + strconv.QuoteToASCII(want) + "\n"
				if !strings.Contains(text, line) {
					t.Errorf("%s is missing %s:\n%s", path, line, text)
				}
			}
		}
		_, err := Render(renderInput(path, url.Values{"logOptions": {"gelf-address=udp://evil.example:1/@pw"}}.Encode(), ""))
		assertUnshowable(t, err, "pw")
	}
	// Elsewhere the key means nothing to the engine.
	out, err := Render(renderInput("/build", "logOptions="+url.QueryEscape("splunk-token=shown"), ""))
	if err != nil || !strings.Contains(string(out.Text), "splunk-token=shown") {
		t.Errorf("err %v:\n%s", err, out.Text)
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
