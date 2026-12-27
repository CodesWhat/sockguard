package filter

import (
	"fmt"
	"testing"
)

func TestLogDriverPolicyExactEndpointValues(t *testing.T) {
	const (
		allowed = "tcp://logs.internal:514"
		backup  = "tcp://backup.internal:514"
		denied  = `x denied: log option "syslog-address" has a value that is not allowed (see allowed_log_endpoint_options)`
	)
	valued := []string{"syslog-address=" + allowed, "syslog-address=" + backup}
	tests := []struct {
		name   string
		listed []string
		args   []string
		want   string
	}{
		{name: "listed value", listed: valued, args: []string{"syslog-address=" + allowed}},
		{name: "second listed value", listed: valued, args: []string{"syslog-address=" + backup}},
		{name: "name is lowered", listed: valued, args: []string{"SYSLOG-ADDRESS=" + allowed}},
		{name: "other value", listed: valued, args: []string{"syslog-address=tcp://evil:514"}, want: denied},
		{name: "value in capitals", listed: valued, args: []string{"syslog-address=TCP://logs.internal:514"}, want: denied},
		{name: "value with trailing space", listed: valued, args: []string{"syslog-address=" + allowed + " "}, want: denied},
		{name: "value with leading space", listed: valued, args: []string{"syslog-address= " + allowed}, want: denied},
		{name: "value with a suffix", listed: valued, args: []string{"syslog-address=" + allowed + "0"}, want: denied},
		{name: "empty value", listed: valued, args: []string{"syslog-address="}, want: denied},
		{name: "no value", listed: valued, args: []string{"syslog-address"}, want: denied},
		{name: "one bad argument beside a good one", listed: valued, args: []string{"syslog-address=" + allowed, "syslog-address=tcp://evil:514"}, want: denied},
		{name: "value holding an equals sign", listed: []string{"splunk-url=https://h/?a=b"}, args: []string{"splunk-url=https://h/?a=b"}},
		{name: "bare name allows any value", listed: []string{"syslog-address"}, args: []string{"syslog-address=tcp://evil:514"}},
		{name: "bare name beside a value allows any", listed: []string{"syslog-address=" + allowed, "syslog-address"}, args: []string{"syslog-address=tcp://evil:514"}},
		{name: "bare name before a value allows any", listed: []string{"syslog-address", "syslog-address=" + allowed}, args: []string{"syslog-address=tcp://evil:514"}},
		{
			name: "a value does not list another name", listed: valued, args: []string{"gelf-address=" + allowed},
			want: `x denied: log option "gelf-address" sets a log destination and is not allowed (see allowed_log_endpoint_options)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newLogDriverPolicy([]string{"syslog"}, tt.listed)
			if got := p.denyArgsReason("x", "syslog", tt.args); got != tt.want {
				t.Fatalf("denyArgsReason() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLogDriverExactEndpointValuesOnEverySurface(t *testing.T) {
	drivers := []string{"syslog"}
	options := []string{"syslog-address=tcp://logs.internal:514"}
	for _, tt := range []struct {
		value string
		deny  bool
	}{{"tcp://logs.internal:514", false}, {"tcp://evil:514", true}} {
		check := func(surface, reason string, err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s inspect() error = %v", surface, err)
			}
			want := ""
			if tt.deny {
				want = fmt.Sprintf("%s denied: log option %q has a value that is not allowed (see allowed_log_endpoint_options)", surface, "syslog-address")
			}
			if reason != want {
				t.Fatalf("%s %s reason = %q, want %q", surface, tt.value, reason, want)
			}
		}
		reason, err := newContainerCreatePolicy(ContainerCreateOptions{AllowedLogDrivers: drivers, AllowedLogEndpointOptions: options}).inspect(nil,
			makeInspectRequest(t, `{"Image":"alpine","HostConfig":{"LogConfig":{"Type":"syslog","Config":{"syslog-address":"`+tt.value+`"}}}}`), "/containers/create")
		check("container create", reason, err)

		p := newLogDriverPolicy(drivers, options)
		check("service", p.denyMapReason("service", "syslog", map[string]string{"syslog-address": tt.value}), nil)
		check("libpod container create", p.denyMapReason("libpod container create", "syslog", map[string]string{"syslog-address": tt.value}), nil)
		check("libpod kube play", p.denyArgsReason("libpod kube play", "syslog", []string{"syslog-address=" + tt.value}), nil)
	}
}
