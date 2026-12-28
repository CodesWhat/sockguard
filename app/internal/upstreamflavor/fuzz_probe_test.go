package upstreamflavor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// fuzzRoundTripper answers every upstream request with one canned response, so
// the probes run end to end (status, headers, bounded body read, decode)
// without a socket.
type fuzzRoundTripper struct {
	status int
	header http.Header
	body   []byte
}

func (rt fuzzRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode:    rt.status,
		Status:        strconv.Itoa(rt.status) + " " + http.StatusText(rt.status),
		Header:        rt.header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(rt.body)),
		ContentLength: int64(len(rt.body)),
		Request:       req,
	}, nil
}

func fuzzClient(status int, server string, body []byte) *http.Client {
	header := make(http.Header)
	if server != "" {
		header.Set("Server", server)
	}
	return &http.Client{Transport: fuzzRoundTripper{status: status, header: header, body: body}}
}

var fuzzStatuses = []int{http.StatusOK, http.StatusOK, http.StatusOK, http.StatusNotFound, http.StatusInternalServerError, http.StatusFound}

// FuzzProbe drives a hostile GET /version answer (status, Server header, body)
// through Probe. The capabilities it returns gate volume-filter semantics and
// the Docker-only loosenings, so the relationships between the fields matter
// as much as the absence of a panic: a Libpod Server header always yields
// Podman, even next to an error; ProbedDocker means a clean Docker
// identification; the conjunctive-volume capability needs Podman, no error and
// a released Podman Engine version of 6 or newer on every such component.
func FuzzProbe(f *testing.F) {
	f.Add(uint8(0), "", []byte(`{"Components":[{"Name":"Engine","Version":"27.3.1"}]}`))
	f.Add(uint8(0), "Docker/27.3.1 (linux)", []byte(`{"Components":[{"Name":"Engine","Version":"27.3.1"}]}`))
	f.Add(uint8(0), "Libpod/6.0.0 (linux)", []byte(`{"Components":[{"Name":"Podman Engine","Version":"6.0.0"}]}`))
	f.Add(uint8(0), "Libpod/6.0.0", []byte(`{"Components":[{"Name":"Podman Engine","Version":"6.18446744073709551616.0"}]}`))
	f.Add(uint8(0), "Libpod/5.8.1", []byte(`{"Components":[{"Name":"Podman Engine","Version":"5.8.1"}]}`))
	f.Add(uint8(0), "Libpod/6.1.0", []byte(`{"Components":[{"Name":"Podman Engine","Version":"v6.1.0+rc.1"},{"Name":"Podman Engine","Version":"06.1.0"}]}`))
	f.Add(uint8(0), "Libpod/6.0.0", []byte(`{"Components":[{"Name":"Engine"}]}`))
	f.Add(uint8(0), "Libpod/6.0.0", []byte(`{"Components":[{"Name":"Podman Engine","Version":6}]}`))
	f.Add(uint8(0), "libpod/6.0.0", []byte(`not json`))
	f.Add(uint8(0), "", []byte(`{"Components":[{"Name":"Podman Engine","Version":"6.0.0"}]}`))
	f.Add(uint8(3), "Libpod/6.0.0", []byte(`{}`))
	f.Add(uint8(5), "", []byte(`{}`))
	f.Add(uint8(0), "", []byte(``))

	f.Fuzz(func(t *testing.T, statusIdx uint8, server string, body []byte) {
		if len(body) > 1<<20 {
			t.Skip()
		}
		status := fuzzStatuses[int(statusIdx)%len(fuzzStatuses)]

		got, err := Probe(context.Background(), fuzzClient(status, server, body))

		if hasPodmanHeader([]string{server}) && got.Flavor != Podman {
			t.Fatalf("Probe(status=%d, Server=%q) = %q, want Podman for a Libpod Server header", status, server, got.Flavor)
		}
		if got.Flavor != "" && got.Flavor != Docker && got.Flavor != Podman {
			t.Fatalf("Probe returned flavor %q, want Docker, Podman or empty", got.Flavor)
		}
		if got.ProbedDocker && (err != nil || got.Flavor != Docker) {
			t.Fatalf("Probe(%q) ProbedDocker with flavor %q and error %v", body, got.Flavor, err)
		}
		if err == nil && got.Flavor == "" {
			t.Fatalf("Probe(%q) succeeded without naming a flavor", body)
		}
		if err == nil && status != http.StatusOK {
			t.Fatalf("Probe accepted HTTP %d", status)
		}
		if got.PodmanConjunctiveVolumeFilters {
			if err != nil || got.Flavor != Podman {
				t.Fatalf("Probe(%q) granted conjunctive volume filters with flavor %q and error %v", body, got.Flavor, err)
			}
			versions := podmanEngineVersions(t, body)
			if len(versions) == 0 {
				t.Fatalf("Probe(%q) granted conjunctive volume filters with no Podman Engine version", body)
			}
			for _, version := range versions {
				if !fuzzReleasedSixOrNewer(version) {
					t.Fatalf("Probe(%q) granted conjunctive volume filters for version %q", body, version)
				}
			}
		}
		if errors.Is(err, ErrAmbiguous) && got.ProbedDocker {
			t.Fatalf("Probe(%q) marked an ambiguous identity as probed Docker", body)
		}
	})
}

// podmanEngineVersions lists the Version strings of every "Podman Engine"
// component the way Probe reads them: a non-string version counts as empty.
func podmanEngineVersions(t *testing.T, body []byte) []string {
	t.Helper()
	var payload versionPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("Probe accepted a /version body that does not decode: %v", err)
	}
	var versions []string
	for _, component := range payload.Components {
		if !strings.EqualFold(strings.TrimSpace(component.Name), "Podman Engine") {
			continue
		}
		var version string
		if err := json.Unmarshal(component.Version, &version); err != nil {
			version = ""
		}
		versions = append(versions, version)
	}
	return versions
}

// fuzzReleasedSixOrNewer is an independent reading of the released-version
// rule: [v]MAJOR.MINOR.PATCH with no leading zeros, an optional +build suffix,
// and no pre-release tag.
func fuzzReleasedSixOrNewer(version string) bool {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	core, build, hasBuild := strings.Cut(version, "+")
	if hasBuild {
		for part := range strings.SplitSeq(build, ".") {
			if part == "" || strings.Trim(part, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "" {
				return false
			}
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') ||
			strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return false
		}
	}
	major, err := strconv.ParseUint(parts[0], 10, 64)
	return err == nil && major >= 6
}

// FuzzProbeInfo drives a hostile GET /info answer through the two probes that
// read it. Both fail closed: ProbeCgroup yields only version "1" or "2" and
// ProbeDockerRootDir only an absolute path, each exactly what the daemon sent,
// and an error never carries a value. A body that decodes to something else is
// an error, not a guess.
func FuzzProbeInfo(f *testing.F) {
	f.Add(uint8(0), []byte(`{"CgroupVersion":"2","DockerRootDir":"/var/lib/docker"}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"1","DockerRootDir":"/mnt/data/docker"}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"3","DockerRootDir":"relative/path"}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":2,"DockerRootDir":null}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"","DockerRootDir":""}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"2","CgroupVersion":"1"}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":2,"CgroupVersion":"2","DockerRootDir":false,"DockerRootDir":"/x"}`))
	f.Add(uint8(0), []byte(`{"cgroupversion":"1","dockerrootdir":"/x"}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"2"} trailing`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"1","SecurityOptions":["name=cgroupns"]}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"1","SecurityOptions":["name=seccomp,profile=default",null]}`))
	f.Add(uint8(0), []byte(`{"CgroupVersion":"1","SecurityOptions":{}}`))
	f.Add(uint8(0), []byte(`[]`))
	f.Add(uint8(0), []byte(`null`))
	f.Add(uint8(0), []byte(``))
	f.Add(uint8(3), []byte(`{"CgroupVersion":"2","DockerRootDir":"/x"}`))

	f.Fuzz(func(t *testing.T, statusIdx uint8, body []byte) {
		if len(body) > 1<<20 {
			t.Skip()
		}
		status := fuzzStatuses[int(statusIdx)%len(fuzzStatuses)]
		client := fuzzClient(status, "", body)

		info, err := ProbeCgroup(context.Background(), client)
		if err != nil {
			if info != (CgroupInfo{}) {
				t.Fatalf("ProbeCgroup(%q) = %+v with error %v", body, info, err)
			}
		} else {
			if info.Version != "1" && info.Version != "2" {
				t.Fatalf("ProbeCgroup(%q) version = %q, want 1 or 2", body, info.Version)
			}
			if status != http.StatusOK {
				t.Fatalf("ProbeCgroup accepted HTTP %d", status)
			}
			var payload struct{ CgroupVersion, SecurityOptions json.RawMessage }
			var want string
			if json.Unmarshal(body, &payload) != nil || json.Unmarshal(payload.CgroupVersion, &want) != nil || want != info.Version {
				t.Fatalf("ProbeCgroup(%q) version = %q, which the body does not carry", body, info.Version)
			}
			var options []string
			if len(payload.SecurityOptions) > 0 && json.Unmarshal(payload.SecurityOptions, &options) != nil {
				t.Fatalf("ProbeCgroup(%q) accepted malformed SecurityOptions", body)
			}
			private := false
			for _, option := range options {
				private = private || strings.Contains(","+option+",", ",name=cgroupns,")
			}
			if info.PrivateDefault != private {
				t.Fatalf("ProbeCgroup(%q) PrivateDefault = %v, want %v", body, info.PrivateDefault, private)
			}
		}

		root, err := ProbeDockerRootDir(context.Background(), client)
		if err != nil {
			if root != "" {
				t.Fatalf("ProbeDockerRootDir(%q) = %q with error %v", body, root, err)
			}
			return
		}
		if !strings.HasPrefix(root, "/") {
			t.Fatalf("ProbeDockerRootDir(%q) = %q, want an absolute path", body, root)
		}
		if status != http.StatusOK {
			t.Fatalf("ProbeDockerRootDir accepted HTTP %d", status)
		}
		var payload struct{ DockerRootDir json.RawMessage }
		var want string
		if json.Unmarshal(body, &payload) != nil || json.Unmarshal(payload.DockerRootDir, &want) != nil || want != root {
			t.Fatalf("ProbeDockerRootDir(%q) = %q, which the body does not carry", body, root)
		}
	})
}
