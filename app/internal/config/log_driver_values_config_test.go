package config

import (
	"slices"
	"strings"
	"testing"
)

func TestLogEndpointOptionValuesValidation(t *testing.T) {
	validate := func(entries ...string) error {
		cfg := Defaults()
		cfg.RequestBody.ContainerCreate.AllowedLogDrivers = []string{"syslog"}
		cfg.RequestBody.ContainerCreate.AllowedLogEndpointOptions = entries
		return Validate(&cfg)
	}
	if err := validate("syslog-address=tcp://a:514", "syslog-address=tcp://b:514", "gelf-address", "splunk-url=https://h/?a=b"); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	for _, tt := range []struct {
		name    string
		entries []string
		want    string
	}{
		{"unknown name", []string{"syslog-addr=tcp://s3cret@a"}, `"syslog-addr" is not a log destination option`},
		{"capital name", []string{"Syslog-Address=tcp://s3cret@a"}, `"Syslog-Address" is not a log destination option`},
		{"padded name", []string{"syslog-address =tcp://s3cret@a"}, `"syslog-address " is not a log destination option`},
		{"empty value", []string{"syslog-address="}, `"syslog-address" has an empty value`},
		{"padded entry", []string{"syslog-address=tcp://s3cret@a "}, "no leading/trailing whitespace"},
		{"bare beside valued", []string{"syslog-address=tcp://s3cret@a", "syslog-address"}, `"syslog-address" is listed both with and without a value`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := validate(tt.entries...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("Validate() error echoes a value: %v", err)
			}
		})
	}
}

func TestLogEndpointOptionValuesFromEnv(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_SERVICE_ALLOWED_LOG_ENDPOINT_OPTIONS", "syslog-address=tcp://a:514,syslog-address=tcp://b:514")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := []string{"syslog-address=tcp://a:514", "syslog-address=tcp://b:514"}
	if got := cfg.RequestBody.Service.AllowedLogEndpointOptions; !slices.Equal(got, want) {
		t.Fatalf("AllowedLogEndpointOptions = %v, want %v", got, want)
	}
}
