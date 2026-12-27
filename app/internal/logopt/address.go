package logopt

import (
	"net/url"
	"regexp"
	"strings"
)

// CredentialsEndpointOption is the awslogs option dockerd appends to the fixed
// credentials host, so its path can be a secret.
// #nosec G101 -- an option name, not a credential
const CredentialsEndpointOption = "awslogs-credentials-endpoint"

// credentialsHost is what dockerd puts in front of CredentialsEndpointOption.
// #nosec G101 -- a fixed address, not a credential
const credentialsHost = "http://169.254.170.2"

// hidden stands in for a part of an address that can hold a credential.
const hidden = "<hidden>"

// addressOptions are the options that take an address or URL.
var addressOptions = map[string]bool{
	"awslogs-endpoint": true, "fluentd-address": true, "gelf-address": true,
	"loki-proxy-url": true, "loki-url": true, "splunk-url": true, "syslog-address": true,
}

// bareAddress is an address with no scheme: a host, with an optional port.
var bareAddress = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?$`)

// OptionName reads an option name the way Podman's compat create does: cut at
// the first "=" and lowercased.
func OptionName(key string) string {
	name, _, _ := strings.Cut(key, "=")
	return strings.ToLower(strings.TrimSpace(name))
}

// IsAddressOption reports whether name, as OptionName returns it, takes an
// address that is shown with its path. CredentialsEndpointOption is not one.
func IsAddressOption(name string) bool { return addressOptions[name] }

// ShownAddress returns the value of the log option key as it can be shown to a
// person: scheme, host, port and path, with userinfo, query values and the
// fragment hidden. ok is false when a non-empty address can't be taken apart
// safely. A value of any other option is returned unchanged.
func ShownAddress(key, value string) (shown string, ok bool) {
	name := OptionName(key)
	if !addressOptions[name] && name != CredentialsEndpointOption {
		return value, true
	}
	// Podman moves everything after an "=" in the name into the address.
	if strings.Contains(key, "=") {
		return "", false
	}
	if value == "" {
		return "", true
	}
	switch {
	case name == CredentialsEndpointOption:
		return shownURL(credentialsHost+value, true)
	case strings.Contains(value, "://"),
		// dockerd takes a syslog socket with one slash too.
		name == "syslog-address" && (strings.HasPrefix(value, "unix:/") || strings.HasPrefix(value, "unixgram:/")):
		return shownURL(value, false)
	case name == "fluentd-address":
		// dockerd adds tcp:// to a fluentd address with no scheme.
		shown, ok = shownURL("tcp://"+value, false)
		return strings.TrimPrefix(shown, "tcp://"), ok
	case bareAddress.MatchString(value):
		return value, true
	}
	return "", false
}

func shownURL(v string, hidePath bool) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Opaque != "" {
		return "", false
	}
	// An unescaped /, ? or # in a password ends the authority early, which
	// leaves the @ outside the userinfo. The host is then unknown, and what
	// parses as one can be part of the password.
	if strings.Contains(v, "@") && (u.User == nil || strings.Contains(u.EscapedPath()+u.RawQuery+u.EscapedFragment(), "@")) {
		return "", false
	}
	path := u.EscapedPath()
	if hidePath && path != "" && path != "/" {
		path = "/" + hidden
	}
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" && path == u.EscapedPath() {
		return v, true
	}
	var b strings.Builder
	b.WriteString(u.Scheme + "://")
	if u.User != nil {
		b.WriteString(hidden + "@")
	}
	b.WriteString(u.Host + path)
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		for i, p := range parts {
			// A part with no =, or only = after the first one (base64
			// padding), can itself be the credential.
			if k, rest, found := strings.Cut(p, "="); found && strings.Trim(rest, "=") != "" {
				parts[i] = k + "=" + hidden
			} else if p != "" {
				parts[i] = hidden
			}
		}
		b.WriteString("?" + strings.Join(parts, "&"))
	}
	if u.Fragment != "" {
		b.WriteString("#" + hidden)
	}
	return b.String(), true
}
