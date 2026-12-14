package route

import "testing"

func TestLegacyRowsExist(t *testing.T) {
	seen := map[[3]string]bool{}
	for _, l := range legacyRows {
		key := [3]string{string(rune('0' + l.consumer)), l.method, l.pattern}
		if seen[key] {
			t.Errorf("legacy override for %s %s is listed twice", l.method, l.pattern)
		}
		seen[key] = true
		if l.override == OverrideNone {
			t.Errorf("%s %s has an empty override", l.method, l.pattern)
		}
		found := false
		for _, e := range table {
			if e.Method == l.method && e.Pattern == l.pattern {
				found = true
			}
		}
		if !found {
			t.Errorf("legacy override names no table row: %s %s", l.method, l.pattern)
		}
	}
}

func TestLegacy(t *testing.T) {
	m, ok := Lookup("GET", "/containers/web/logs")
	if !ok {
		t.Fatal("no route for GET /containers/web/logs")
	}
	if got := Legacy(ConsumerProxy, m.ID); got != OverrideLibpodGrammar {
		t.Errorf("Legacy(proxy, container logs) = %d, want OverrideLibpodGrammar", got)
	}
	m, _ = Lookup("POST", "/containers/web/attach")
	if got := Legacy(ConsumerProxy, m.ID); got != OverrideNone {
		t.Errorf("Legacy(proxy, container attach) = %d, want OverrideNone (upgrade rows are matched on the full path)", got)
	}
	m, _ = Lookup("POST", "/exec/abc/start")
	if got := Legacy(ConsumerProxy, m.ID); got != OverrideSingleSegment {
		t.Errorf("Legacy(proxy, exec start) = %d, want OverrideSingleSegment", got)
	}
	m, _ = Lookup("POST", "/exec/abc/resize")
	if got := Legacy(ConsumerFilter, m.ID); got != OverrideSingleSegment {
		t.Errorf("Legacy(filter, exec resize) = %d, want OverrideSingleSegment", got)
	}
	m, _ = Lookup("POST", "/libpod/manifests/web/push")
	if got := Legacy(ConsumerProxy, m.ID); got != OverrideLegacyAPIVersion {
		t.Errorf("Legacy(proxy, manifest push) = %d, want OverrideLegacyAPIVersion", got)
	}
	m, _ = Lookup("GET", "/libpod/containers/web/logs")
	if got := Legacy(ConsumerProxy, m.ID); got != OverrideNone {
		t.Errorf("Legacy(proxy, libpod logs) = %d, want OverrideNone", got)
	}
	// Out-of-range arguments read as no override.
	if got := Legacy(0, 0); got != OverrideNone {
		t.Errorf("Legacy(0, 0) = %d", got)
	}
	if got := Legacy(consumerEnd, 0); got != OverrideNone {
		t.Errorf("Legacy(end, 0) = %d", got)
	}
	if got := Legacy(ConsumerProxy, ID(len(table))); got != OverrideNone {
		t.Errorf("Legacy(proxy, past the table) = %d", got)
	}
	m, _ = Lookup("GET", "/libpod/containers/web/logs")
	if got := Legacy(ConsumerVisibility, m.ID); got != OverrideGreedyName {
		t.Errorf("Legacy(visibility, libpod logs) = %d, want OverrideGreedyName", got)
	}
	m, _ = Lookup("GET", "/libpod/images/web/resolve")
	if got := Legacy(ConsumerVisibility, m.ID); got != OverrideUngated {
		t.Errorf("Legacy(visibility, libpod image resolve) = %d, want OverrideUngated", got)
	}
	m, _ = Lookup("GET", "/volumes/web")
	if got := Legacy(ConsumerResponseFilter, m.ID); got != OverrideSingleSegment {
		t.Errorf("Legacy(responsefilter, volume inspect) = %d, want OverrideSingleSegment", got)
	}
}

func TestLegacyOwnership(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         Override
	}{
		{"GET", "/volumes/web", OverrideSingleSegment},
		{"POST", "/exec/abc/start", OverrideSingleSegment},
		{"DELETE", "/images/web", OverrideImageSuffixTrim},
		{"DELETE", "/containers/web", OverrideCheckpointDelete},
		{"GET", "/libpod/containers/web/healthcheck", OverrideSingleSegment},
		{"POST", "/libpod/networks/web/connect", OverrideAnyMethod},
		{"POST", "/libpod/networks/web/disconnect", OverrideAnyMethod},
		{"POST", "/libpod/commit", OverrideAnyMethod},
		{"POST", "/libpod/networks/web/update", OverrideNone},
		{"POST", "/swarm/join", OverrideUngated},
		{"POST", "/swarm/leave", OverrideNone},
		{"GET", "/containers/web/json", OverrideNone},
	} {
		m, ok := Lookup(tc.method, tc.path)
		if !ok {
			t.Fatalf("no route for %s %s", tc.method, tc.path)
		}
		if got := Legacy(ConsumerOwnership, m.ID); got != tc.want {
			t.Errorf("Legacy(ownership, %s %s) = %d, want %d", tc.method, tc.path, got, tc.want)
		}
	}
}
