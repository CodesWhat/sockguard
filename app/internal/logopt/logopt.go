// Package logopt holds what the response filter and the approval renderer
// know about log driver options. It imports nothing from this module.
package logopt

// Replayable names the built-in log driver options (moby v28.5.2 and
// docker-v29.0.0, daemon/logger) whose values pass through redact_sensitive_data and are
// shown on the approval page. Clients
// recreate containers and services from inspect output, and dockerd refuses to
// start a logger whose sizes, counts or switches read "<redacted>". None of
// these carries a credential, an address or a host location. Names match
// exactly, as dockerd reads them; any other key is redacted.
var Replayable = map[string]bool{
	// Delivery mode and dual-logging cache, accepted with any driver.
	"mode": true, "max-buffer-size": true,
	"cache-disabled": true, "cache-max-size": true, "cache-max-file": true, "cache-compress": true,
	// local and json-file rotation.
	"max-size": true, "max-file": true, "compress": true,
	// Log metadata. tag is a template, the rest select label and environment
	// variable names, not values.
	"tag": true, "labels": true, "labels-regex": true, "env": true, "env-regex": true,
	// fluentd delivery tuning.
	"fluentd-async": true, "fluentd-async-reconnect-interval": true, "fluentd-buffer-limit": true,
	"fluentd-max-retries": true, "fluentd-read-timeout": true, "fluentd-request-ack": true,
	"fluentd-retry-wait": true, "fluentd-sub-second-precision": true, "fluentd-write-timeout": true,
	// gelf compression and reconnects.
	"gelf-compression-level": true, "gelf-compression-type": true,
	"gelf-tcp-max-reconnect": true, "gelf-tcp-reconnect-delay": true,
	// splunk formatting and switches.
	"splunk-format": true, "splunk-gzip": true, "splunk-gzip-level": true,
	"splunk-index-acknowledgment": true, "splunk-insecureskipverify": true, "splunk-verify-connection": true,
	// syslog formatting and switches.
	"syslog-facility": true, "syslog-format": true, "syslog-tls-skip-verify": true,
	// gcplogs switch.
	"gcp-log-cmd": true,
}
