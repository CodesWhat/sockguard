package logopt

import "testing"

func TestShownAddress(t *testing.T) {
	for _, tc := range []struct {
		key, value, want string
		ok               bool
	}{
		{"splunk-token", "a/@b", "a/@b", true},
		{"syslog-address", "", "", true},
		{"syslog-address", "logs.example:514", "logs.example:514", true},
		{"Syslog-Address", "tcp://user:pw@logs.example:514", "tcp://<hidden>@logs.example:514", true},
		{"fluentd-address", "x@logs.example:24224", "<hidden>@logs.example:24224", true},
		{"loki-url", "https://logs.example/in?a=b&c2VjcmV0cA==#f", "https://logs.example/in?a=<hidden>&<hidden>#<hidden>", true},
		{CredentialsEndpointOption, "/v2/credentials/pw", "http://169.254.170.2/<hidden>", true},
		{"syslog-address", "unix:/dev/log", "unix:/dev/log", true},
		{"syslog-address", "unixgram:/dev/log?pw", "unixgram:///dev/log?<hidden>", true},
		{"syslog-address", "unix:/dev/@log", "", false},
		{"syslog-address", "tcp://logs.example/@", "", false},
		{"syslog-address", "pw@logs.example", "", false},
		{"syslog-address=tcp://logs.example", "x", "", false},
		{"syslog-address", "https:opaque", "", false},
	} {
		got, ok := ShownAddress(tc.key, tc.value)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ShownAddress(%q, %q) = %q, %v, want %q, %v", tc.key, tc.value, got, ok, tc.want, tc.ok)
		}
	}
}

func TestOptionName(t *testing.T) {
	if got := OptionName(" Driver=k8s-file"); got != "driver" {
		t.Errorf("OptionName() = %q, want driver", got)
	}
}
