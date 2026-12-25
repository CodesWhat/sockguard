package filter

import (
	"bytes"
	"io"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestDockerBuildOptionsDoNotRequirePodmanGrants(t *testing.T) {
	for _, query := range []string{"shmsize=67108864", "ulimits=%5B%5D", "extrahosts=one:127.0.0.1&extrahosts=two:127.0.0.2", "isolation=default"} {
		p := newBuildPolicy(BuildOptions{AllowRunInstructions: true, AllowRemoteContext: true})
		req := httptest.NewRequest("POST", "/build?"+query, strings.NewReader("build context"))
		reason, err := p.inspect(testLogger(), req, "/build")
		if err != nil || reason != "" {
			t.Fatalf("Docker option %s refused: %q, %v", query, reason, err)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != "build context" || req.URL.RawQuery != query {
			t.Fatal("Docker request changed")
		}
	}
}

func TestPodmanRunBuildNeedsExplicitPrivateNetwork(t *testing.T) {
	for _, tc := range []struct {
		query  string
		denied bool
	}{
		{"", true}, {"networkmode=none", true},
		{"nsoptions=" + url.QueryEscape(`[{"Name":"network","Host":true}]`), true},
		{"nsoptions=" + url.QueryEscape(`[{"Name":"network","Path":"/proc/1/ns/net"}]`), true},
		{"nsoptions=" + url.QueryEscape(`[{"Name":"network"}]`), false},
		{"nsoptions=" + url.QueryEscape(`[{"Name":"network"}]`) + "&networkmode=none", false},
		{"nsoptions=" + url.QueryEscape(`[{"Name":"network"}]`) + "&isolation=chroot", true},
		{"nsoptions=" + url.QueryEscape(`[{"Name":"network"},{"Name":"network","Host":true}]`), true},
		{"nsoptions=[]", true}, {"nsoptions=invalid", true},
	} {
		t.Run(tc.query, func(t *testing.T) {
			p := newBuildPolicy(BuildOptions{AllowRunInstructions: true})
			req := httptest.NewRequest("POST", "/libpod/build?"+tc.query, nil)
			reason, err := p.inspect(testLogger(), req, "/libpod/build")
			if err != nil || (reason != "") != tc.denied {
				t.Fatalf("reason %q, error %v, denied=%v", reason, err, tc.denied)
			}
		})
	}
}

func TestPodmanRunBuildIsolationModes(t *testing.T) {
	sent := mustBuildContextTar(t, "Dockerfile", "FROM alpine\n")
	for _, route := range []string{"/libpod/build", "/v6.1.4/libpod/build", "/build"} {
		for _, mode := range []string{"0", "1", "3", "oci", "rootless", "2", "chroot", "4"} {
			for _, granted := range []bool{false, true} {
				t.Run(route+"/"+mode+"/granted="+strconv.FormatBool(granted), func(t *testing.T) {
					opts := BuildOptions{AllowRunInstructions: true, AllowRemoteContext: true, PodmanUpstream: true}
					if granted {
						opts.AllowedPodmanControls = []string{"isolation"}
					}
					query := url.Values{"nsoptions": {`[{"Name":"network","Host":false}]`}, "isolation": {mode}}.Encode()
					req := httptest.NewRequest("POST", route+"?"+query, bytes.NewReader(sent))
					path := "/libpod/build"
					if route == "/build" {
						path = route
					}
					p := newBuildPolicy(opts)
					reason, err := p.inspect(testLogger(), req, path)
					denied := !granted || mode == "2" || mode == "chroot" || mode == "4"
					if err != nil || (reason != "") != denied {
						t.Fatalf("reason %q, error %v, denied=%v", reason, err, denied)
					}
					if !denied {
						body, err := io.ReadAll(req.Body)
						if err != nil || !bytes.Equal(body, sent) || req.URL.RawQuery != query {
							t.Fatal("Podman request changed")
						}
					}
				})
			}
		}
	}
}

func TestPodmanSBOMBuildControls(t *testing.T) {
	private := url.QueryEscape(`[{"Name":"network"}]`)
	run := BuildOptions{AllowRunInstructions: true, PodmanUpstream: true,
		AllowedPodmanControls: []string{"sbom-scanner-command", "sbom-scanner-image"}}
	noRun := BuildOptions{PodmanUpstream: true}
	hostWrite := BuildOptions{PodmanUpstream: true, AllowBlindWrites: true}
	cases := []struct {
		name   string
		opts   BuildOptions
		path   string
		query  string
		denied bool
	}{
		{"command RUN off", noRun, "/build", "sbom-scanner-command=id", true},
		{"command RUN off libpod", noRun, "/libpod/build", "sbom-scanner-command=id", true},
		{"command RUN on no grant", BuildOptions{AllowRunInstructions: true, PodmanUpstream: true}, "/libpod/build", "nsoptions=" + private + "&sbom-scanner-command=id", true},
		{"scanner image RUN off", noRun, "/libpod/build", "sbom-scanner-image=alpine", true},
		{"scanner image RUN off compat", noRun, "/build", "sbom-scanner-image=alpine", true},
		{"output no host-write", noRun, "/libpod/build", "sbom-output=/etc/cron.d/x", true},
		{"purl output no host-write", noRun, "/build", "sbom-purl-output=/x", true},
		{"image output no host-write", noRun, "/libpod/build", "sbom-image-output=/x", true},
		{"image purl output no host-write", noRun, "/libpod/build", "sbom-image-purl-output=/x", true},
		{"output with host-write", hostWrite, "/libpod/build", "sbom-output=/x", false},
		{"long s spelling", noRun, "/libpod/build", "ſbom-scanner-command=id", true},
		{"long s output", noRun, "/libpod/build", "ſbom-output=/x", true},
		{"upper case", noRun, "/libpod/build", "SBOM-Scanner-Command=id", true},
		{"upper case output", noRun, "/build", "SBOM-OUTPUT=/x", true},
		{"unknown sbom key", hostWrite, "/libpod/build", "sbom-x=1", true},
		{"unknown long s sbom key", hostWrite, "/libpod/build", "ſbom-x=1", true},
		{"merge strategy alone", noRun, "/libpod/build", "sbom-merge-strategy=merge", false},
		{"allowed combination", run, "/libpod/build", "nsoptions=" + private + "&sbom-scanner-image=alpine&sbom-scanner-command=id", false},
		{"allowed combination compat", run, "/build", "nsoptions=" + private + "&sbom-scanner-image=alpine&sbom-scanner-command=id", false},
		{"allowed other case still refused", run, "/libpod/build", "nsoptions=" + private + "&SBOM-Scanner-Command=id", true},
		{"docker upstream ignores sbom", BuildOptions{}, "/build", "sbom-scanner-command=id&sbom-output=/x&sbom-x=1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newBuildPolicy(tc.opts)
			req := boundedRequest(t, "POST", tc.path+"?"+tc.query, strings.NewReader("build context"))
			reason, err := p.inspect(testLogger(), req, tc.path)
			// The stub body isn't a tar, so an admitted request still ends in the
			// context inspector's refusal. That one isn't a SBOM verdict.
			denied := reason != "" && !strings.Contains(reason, "unable to inspect")
			if err != nil || denied != tc.denied {
				t.Fatalf("reason %q, error %v, denied=%v", reason, err, tc.denied)
			}
		})
	}
}
