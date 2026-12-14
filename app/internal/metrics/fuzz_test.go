package metrics

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// routeLabelSet is every label RouteCategory is allowed to emit. It is built
// from the route families, so a new family or action is picked up without
// touching the fuzz target.
func routeLabelSet() map[string]struct{} {
	set := map[string]struct{}{
		"unknown": {}, "/": {}, "/_ping": {}, "/version": {}, "/events": {},
		"/info": {}, "/build": {},
	}
	for _, f := range []*routeFamily{
		containersFamily, execFamily, imagesFamily, volumesFamily, networksFamily,
		secretsFamily, configsFamily, servicesFamily, nodesFamily, pluginsFamily,
		swarmFamily, systemFamily,
	} {
		for _, label := range []string{f.base, f.id, f.anyAction} {
			if label != "" {
				set[label] = struct{}{}
			}
		}
		for _, label := range f.staticTail {
			set[label] = struct{}{}
		}
		for _, label := range f.actions {
			set[label] = struct{}{}
		}
	}
	return set
}

// oracleVersionSegment spells out the API version prefix form independently of
// apipath.IsVersionSegment: "v" and a digit, then digits, letters, '.' and '-'
// (Docker's "v1.45" and Podman's "v5.8.1-dev").
var oracleVersionSegment = regexp.MustCompile(`^v[0-9][0-9A-Za-z.-]*$`)

func firstRouteSegment(path string) string {
	trimmed := strings.TrimLeft(path, "/")
	if i := strings.IndexByte(trimmed, '/'); i >= 0 {
		return trimmed[:i]
	}
	return trimmed
}

// FuzzRouteCategory pins the cardinality guarantee that makes RouteCategory
// safe to use as a Prometheus label: whatever the request path says, the label
// comes from a finite set, and neither a Docker version prefix nor trailing
// slashes change it.
func FuzzRouteCategory(f *testing.F) {
	for _, seed := range []string{
		"", "/", "/_ping", "/v1.45/containers/json", "/containers/abc123/stop",
		"/v1.45/containers/abc/logs", "/images/ghcr.io/owner/name:tag/json",
		"/images/create", "/volumes/prune", "/plugins/foo/bar/enable",
		"/swarm/init", "/swarm/whatever", "/system/df", "/containers//json",
		"/v5.8.1-dev/info", "/v1.45", "//containers//", "/nodes/n1/update",
		"/exec/abc/start", "/secrets/create", "/unknown/thing", " /containers ", "/v0 ",
	} {
		f.Add(seed)
	}
	allowed := routeLabelSet()
	f.Fuzz(func(t *testing.T, path string) {
		got := RouteCategory(path)
		if _, ok := allowed[got]; !ok {
			t.Fatalf("RouteCategory(%q) = %q, outside the finite label set", path, got)
		}

		// TrimSpace runs on the whole path first, so trailing whitespace on the
		// last segment must not decide whether that segment looks like a
		// version once a prefix is in front of it.
		if strings.HasPrefix(path, "/") && strings.TrimSpace(path) == path &&
			!oracleVersionSegment.MatchString(firstRouteSegment(path)) {
			if prefixed := RouteCategory("/v1.45" + path); prefixed != got {
				t.Fatalf("version prefix changed the label: RouteCategory(%q) = %q, with /v1.45 = %q", path, got, prefixed)
			}
		}
		if trimmed := strings.TrimSpace(path); trimmed != "" && trimmed == path {
			if slashed := RouteCategory(path + "/"); slashed != got {
				t.Fatalf("trailing slash changed the label: RouteCategory(%q) = %q, with slash = %q", path, got, slashed)
			}
		}
	})
}

// unescapePrometheusLabel parses one quoted Prometheus label value the way the
// text exposition format defines it: only \\, \n and \" escapes are legal, and
// a bare quote or newline inside the value is a framing error.
func unescapePrometheusLabel(t *testing.T, quoted string) (string, bool) {
	t.Helper()
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return "", false
	}
	inner := quoted[1 : len(quoted)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		switch c := inner[i]; c {
		case '"', '\n':
			return "", false
		case '\\':
			i++
			if i >= len(inner) {
				return "", false
			}
			switch inner[i] {
			case '\\':
				b.WriteByte('\\')
			case 'n':
				b.WriteByte('\n')
			case '"':
				b.WriteByte('"')
			default:
				return "", false
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// FuzzLabelValueRoundTrip checks labelValue against an independent parser for
// the exposition format. The output must be valid UTF-8 and never contain a raw
// newline or an unescaped quote, and decoding it must give back the input with
// any invalid UTF-8 replaced by U+FFFD.
func FuzzLabelValueRoundTrip(f *testing.F) {
	for _, seed := range []string{
		"", "default", `a"b`, "a\nb", `a\b`, `\"`, `\\n`, "line1\nline2\\\"", "profile-ci",
		"/containers/{id}", "\x00\xff", "tab\there",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		quoted := labelValue(value)
		if !utf8.ValidString(quoted) {
			t.Fatalf("labelValue(%q) = %q is not valid UTF-8", value, quoted)
		}
		got, ok := unescapePrometheusLabel(t, quoted)
		if !ok {
			t.Fatalf("labelValue(%q) = %q is not a well-formed quoted label value", value, quoted)
		}
		if want := strings.ToValidUTF8(value, "\uFFFD"); got != want {
			t.Fatalf("labelValue(%q) = %q decodes to %q, want %q", value, quoted, got, want)
		}
	})
}
