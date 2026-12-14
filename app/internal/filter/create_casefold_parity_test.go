package filter

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The create gates read their SecurityOpt and NetworkMode values through
// strings.ToLower, which folds a few runes EqualFold doesn't (U+0130 lowers to
// "i"). These pin the verdicts the lowered intent has to keep giving, with the
// reason the inline checks gave before the intent existed.

func inspectCompatForCasefold(t *testing.T, opts ContainerCreateOptions, body string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	reason, err := newContainerCreatePolicy(opts).inspect(nil, req, "/containers/create")
	return inspectorDenyReason(t, reason, err)
}

func TestCompatSystemPathsKeepsToLowerFolding(t *testing.T) {
	const denied = "container create denied: systempaths=unconfined is not allowed"
	cases := []struct {
		name  string
		entry string
		want  string
	}{
		{"plain", "systempaths=unconfined", denied},
		{"upper", "systempaths=UNCONFINED", denied},
		{"colon separator", "systempaths:unconfined", denied},
		{"surrounding space", " SystemPaths= unconfined ", denied},
		{"dotted capital I", "systempaths=unconfİned", denied},
		{"dotted capital I upper rest", "SYSTEMPATHS=UNCONFİNED", denied},
		{"dotless i", "systempaths=unconfıned", ""},
		{"other value", "systempaths=default", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"HostConfig":{"SecurityOpt":["` + tc.entry + `"]}}`
			opts := ContainerCreateOptions{DenyUnconfinedSystemPaths: true}
			if got := inspectCompatForCasefold(t, opts, body); got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
			if got := inspectCompatForCasefold(t, ContainerCreateOptions{}, body); got != "" {
				t.Fatalf("with the gate off, reason = %q, want allow", got)
			}
		})
	}
}

// TestCompatNetworkNameMatchesNetworkModeRefs holds the network a lowered
// NetworkMode names to the one dockerNetworkModeRefs reads: the keyword and
// namespace-join refusals fold with ToLower, the reserved names match exactly.
func TestCompatNetworkNameMatchesNetworkModeRefs(t *testing.T) {
	cases := []struct {
		mode     string
		wantName string
		wantOK   bool
		wantRefs []string
	}{
		{"", "", false, []string{"bridge"}},
		{"default", "", false, []string{"bridge"}},
		{"none", "", false, nil},
		{"host", "", false, []string{"host"}},
		{"Host", "Host", true, []string{"Host"}},
		{"NONE", "NONE", true, []string{"NONE"}},
		{"bridge", "bridge", true, []string{"bridge"}},
		{"mynet", "mynet", true, []string{"mynet"}},
		{"container:abc", "", false, nil},
		{"Container:abc", "", false, nil},
		{"contaIner:abc", "", false, nil},
		{"contaİner:abc", "", false, nil},
		{"servİce:abc", "", false, nil},
		{"ſervice:abc", "ſervice:abc", true, []string{"ſervice:abc"}},
		{" ns:/proc/1/ns/net", "", false, nil},
		{"NS:/x", "", false, nil},
		{"SLİRP4NETNS", "", false, nil},
		{" pasta ", "", false, nil},
		{"paſta", "paſta", true, []string{"paſta"}},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			name, ok := compatNetworkName(tc.mode)
			if name != tc.wantName || ok != tc.wantOK {
				t.Fatalf("compatNetworkName(%q) = (%q, %v), want (%q, %v)", tc.mode, name, ok, tc.wantName, tc.wantOK)
			}
			var refs networkRefs
			dockerNetworkModeRefs(tc.mode, &refs)
			if !slices.Equal(refs.refs, tc.wantRefs) {
				t.Fatalf("dockerNetworkModeRefs(%q) refs = %q, want %q", tc.mode, refs.refs, tc.wantRefs)
			}
			refused := refs.refusal != ""
			if refused && ok {
				t.Fatalf("dockerNetworkModeRefs refuses %q but compatNetworkName names %q", tc.mode, name)
			}
			if !refused && tc.mode != "" && tc.mode != "default" && tc.mode != "none" && tc.mode != "host" && !ok {
				t.Fatalf("dockerNetworkModeRefs names %q but compatNetworkName doesn't", tc.mode)
			}
		})
	}
}
