package filter

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzWorkloadJoinsNetNS checks netns-join detection on submitted container
// and pod creates. It must not panic on any body, must be deterministic, and a
// Docker NetworkMode of "container:X" or "ns:X" (any prefix case) or a libpod
// netns mode of "container" or "path" must always set JoinsNetNS.
func FuzzWorkloadJoinsNetNS(f *testing.F) {
	f.Add("container:abc", "bridge", "x")
	f.Add("CONTAINER:abc", "", "")
	f.Add("Ns:/proc/1/ns/net", "", "")
	f.Add("  container:abc", "", "")
	f.Add("container", "container", "")
	f.Add("host", "Path", "")
	f.Add("bridge", "bridge", "pod1")
	f.Add("", "", "   ")
	f.Add("none", "", "")
	f.Add("ns", "", "")
	f.Add("\x00container:a", "\u212aontainer", "")

	f.Fuzz(func(t *testing.T, networkMode, nsMode, pod string) {
		dockerBody, err := json.Marshal(map[string]any{
			"Image":      "img",
			"HostConfig": map[string]any{"NetworkMode": networkMode},
		})
		if err != nil {
			t.Skip()
		}
		libpodBody, err := json.Marshal(map[string]any{
			"image": "img",
			"netns": map[string]any{"nsmode": nsMode},
			"pod":   pod,
		})
		if err != nil {
			t.Skip()
		}
		podBody, err := json.Marshal(map[string]any{
			"infra_image": "img",
			"netns":       map[string]any{"nsmode": nsMode},
		})
		if err != nil {
			t.Skip()
		}

		docker, derr := decodeDockerCreateWorkload(dockerBody)
		libpod, lerr := decodeLibpodCreateWorkload(libpodBody)
		podW, perr := decodeLibpodPodCreateWorkload(podBody)
		if derr != nil || lerr != nil || perr != nil {
			t.Fatalf("well-formed bodies failed to decode: %v %v %v", derr, lerr, perr)
		}
		if again, _ := decodeDockerCreateWorkload(dockerBody); again.JoinsNetNS != docker.JoinsNetNS {
			t.Fatalf("not deterministic for NetworkMode %q", networkMode)
		}

		lowered := strings.ToLower(strings.TrimSpace(networkMode))
		if (strings.HasPrefix(lowered, "container:") || strings.HasPrefix(lowered, "ns:")) && !docker.JoinsNetNS {
			t.Fatalf("NetworkMode %q must join a netns", networkMode)
		}
		mode := strings.ToLower(strings.TrimSpace(nsMode))
		if (mode == "container" || mode == "path") && (!libpod.JoinsNetNS || !podW.JoinsNetNS) {
			t.Fatalf("libpod nsmode %q must join a netns", nsMode)
		}
		if strings.TrimSpace(pod) != "" && !libpod.JoinsNetNS {
			t.Fatalf("libpod container in pod %q must join a netns", pod)
		}

		// Arbitrary raw bodies must never panic either decoder.
		for _, raw := range [][]byte{[]byte(networkMode), []byte(nsMode), []byte(pod)} {
			_, _ = decodeDockerCreateWorkload(raw)
			_, _ = decodeLibpodCreateWorkload(raw)
			_, _ = decodeLibpodPodCreateWorkload(raw)
		}
	})
}

// FuzzIsNonCanonicalMethodSpelling checks the method canonicalization gate:
// no panic, deterministic, canonical upper-case methods are never refused, and
// a case variant of a standard method is always refused.
func FuzzIsNonCanonicalMethodSpelling(f *testing.F) {
	for _, m := range []string{"GET", "get", "Get", "POST", "pOsT", "DELETE", "delete", "HEAD", "OPTIONS", "CONNECT", "TRACE", "PATCH", "PUT", "", "BREW", "brew", "ǅET", "g\u0117t", "\x00", "ſet"} {
		f.Add(m)
	}

	f.Fuzz(func(t *testing.T, method string) {
		got := isNonCanonicalMethodSpelling(method)
		if got != isNonCanonicalMethodSpelling(method) {
			t.Fatalf("not deterministic for %q", method)
		}
		if method == strings.ToUpper(method) && got {
			t.Fatalf("upper-case method %q was refused", method)
		}
		switch strings.ToUpper(method) {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
			// ToUpper folds non-ASCII (U+017F -> S), which the gate must not,
			// so only assert refusal for pure-ASCII spellings.
			ascii := true
			for i := 0; i < len(method); i++ {
				if method[i] >= 0x80 {
					ascii = false
				}
			}
			if ascii && method != strings.ToUpper(method) && !got {
				t.Fatalf("case variant %q of a standard method was accepted", method)
			}
		}
	})
}
