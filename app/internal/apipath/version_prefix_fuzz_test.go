package apipath

import (
	"strconv"
	"strings"
	"testing"
)

// FuzzVersionPrefixMajorMinor checks the Docker API version reader that
// compatibility gates fail closed on. Beyond not panicking: a path with no
// prefix reports present=false/ok=true, a reported version round-trips through
// formatting back to the same prefix StripVersionPrefix removes, the result is
// deterministic, and a failed parse never leaks a version.
func FuzzVersionPrefixMajorMinor(f *testing.F) {
	f.Add("/v1.44/containers/json")
	f.Add("/v1.44.0/containers/json")
	f.Add("/v1/containers/json")
	f.Add("/v1.44.0.1/containers/json")
	f.Add("/v1.x/containers/json")
	f.Add("/v99999.1/info")
	f.Add("/v0.0/info")
	f.Add("/v/info")
	f.Add("/v1./info")
	f.Add("/v.1/info")
	f.Add("/v1.44")
	f.Add("//v1.44//containers/json")
	f.Add("/./v1.44/../v1.40/info")
	f.Add("/v1.44/")
	f.Add("/containers/json")
	f.Add("")
	f.Add("/")
	f.Add("/v1.-1/info")
	f.Add("/v+1.2/info")
	f.Add("/v１.４４/info")

	f.Fuzz(func(t *testing.T, raw string) {
		major, minor, present, ok := VersionPrefixMajorMinor(raw)
		major2, minor2, present2, ok2 := VersionPrefixMajorMinor(raw)
		if major != major2 || minor != minor2 || present != present2 || ok != ok2 {
			t.Fatalf("not deterministic for %q", raw)
		}

		if !present {
			if !ok || major != 0 || minor != 0 {
				t.Fatalf("no prefix must be (0,0,false,true), got (%d,%d,%v,%v) for %q", major, minor, present, ok, raw)
			}
			return
		}
		if !ok {
			if major != 0 || minor != 0 {
				t.Fatalf("failed parse leaked version %d.%d for %q", major, minor, raw)
			}
			return
		}
		if major < 0 || minor < 0 || major > 9999 || minor > 9999 {
			t.Fatalf("version out of range %d.%d for %q", major, minor, raw)
		}

		// The version read must be the prefix StripVersionPrefix removes.
		canon := CanonicalizePath(raw)
		stripped := StripVersionPrefix(canon)
		prefix := strings.TrimSuffix(canon[:len(canon)-len(stripped)], "/")
		if !strings.HasPrefix(prefix, "/v") {
			t.Fatalf("present version but prefix %q for %q", prefix, raw)
		}
		parts := strings.Split(strings.TrimPrefix(prefix, "/v"), ".")
		if len(parts) < 1 || len(parts) > 3 {
			t.Fatalf("ok version with %d parts in %q", len(parts), prefix)
		}
		if got, err := strconv.Atoi(parts[0]); err != nil || got != major {
			t.Fatalf("major %d does not round-trip %q (%v)", major, prefix, err)
		}
		wantMinor := 0
		if len(parts) > 1 {
			var err error
			if wantMinor, err = strconv.Atoi(parts[1]); err != nil {
				t.Fatalf("minor part %q not numeric but ok", parts[1])
			}
		}
		if wantMinor != minor {
			t.Fatalf("minor %d does not round-trip %q", minor, prefix)
		}
		// Numeric comparison semantics: 1.44 and 1.44.0 are the same version.
		if len(parts) == 3 {
			short := "/v" + parts[0] + "." + parts[1] + stripped
			if !strings.HasPrefix(stripped, "/") {
				short = "/v" + parts[0] + "." + parts[1] + "/" + stripped
			}
			sm, sn, sp, sok := VersionPrefixMajorMinor(short)
			if sp && sok && (sm != major || sn != minor) {
				t.Fatalf("%q and %q disagree: %d.%d vs %d.%d", prefix, short, major, minor, sm, sn)
			}
		}
	})
}
