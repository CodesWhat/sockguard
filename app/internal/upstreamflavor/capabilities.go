package upstreamflavor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Capabilities records engine identity and positively verified filter semantics.
// The zero volume capability keeps unknown Podman releases restricted.
type Capabilities struct {
	Flavor                         Flavor
	PodmanConjunctiveVolumeFilters bool
	// CgroupV1 is true only when GET /info reported CgroupVersion "1", with no
	// private default cgroup namespace, on every upstream endpoint. Unknown,
	// unprobed and mixed all stay false.
	CgroupV1 bool
	// CgroupV1ProbeFailed is set when a cgroup version probe errored (as
	// opposed to answering that the daemon is not v1), so the caller can start
	// the short retry instead of waiting for the next regular tick.
	CgroupV1ProbeFailed bool
	// ProbedDocker is set only when GET /version positively identified
	// dockerd without error. Flavor can say Docker with no probe behind it
	// (an explicit upstream.flavor: docker, or a zero value), and that is not
	// the evidence a gate that loosens for Docker needs. For a set of
	// endpoints it is true only when every one probed as Docker.
	ProbedDocker bool
	// MixedEngines is set when upstream.flavor forces Podman but at least one
	// endpoint was not positively identified as Podman by a successful probe,
	// so a Docker daemon may serve requests. Auto detection refuses a set that
	// disagrees, so this only arises from an explicit override.
	MixedEngines bool
}

// Probe reads identity from /version and the Libpod product in Server headers.
// A positive Podman identity survives an error so an explicit Docker override
// cannot hide it. Errors never grant a volume-filter capability.
func Probe(ctx context.Context, client *http.Client) (Capabilities, error) {
	observed := Capabilities{}
	if client == nil {
		return observed, errors.New("upstream flavor: no upstream client")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, versionURL, nil)
	if err != nil {
		return observed, fmt.Errorf("upstream flavor: build GET /version: %w", err)
	}
	probeClient := *client
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := probeClient.Do(req)
	if err != nil {
		return observed, fmt.Errorf("upstream flavor: GET /version: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var versions []string
	if hasPodmanHeader(resp.Header.Values("Server")) {
		observed.Flavor = Podman
	}
	if resp.StatusCode != http.StatusOK {
		return observed, fmt.Errorf("upstream flavor: GET /version returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVersionBodyBytes+1))
	if err != nil {
		return observed, fmt.Errorf("upstream flavor: read /version response: %w", err)
	}
	if len(body) > maxVersionBodyBytes {
		return observed, fmt.Errorf("upstream flavor: /version response exceeds %d bytes", maxVersionBodyBytes)
	}
	var payload versionPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return observed, fmt.Errorf("upstream flavor: decode /version response: %w", err)
	}
	for _, component := range payload.Components {
		if strings.Contains(strings.ToLower(strings.TrimSpace(component.Name)), podmanComponentMarker) {
			observed.Flavor = Podman
			if strings.EqualFold(strings.TrimSpace(component.Name), "Podman Engine") {
				var engineVersion string
				if err := json.Unmarshal(component.Version, &engineVersion); err != nil {
					engineVersion = ""
				}
				versions = append(versions, engineVersion)
			}
		}
	}
	flavor, err := classifyPayload(payload)
	if observed.Flavor == Podman {
		if flavor == Docker {
			return observed, fmt.Errorf("%w: Libpod Server header contradicts Docker Engine component", ErrAmbiguous)
		}
		if err != nil && !errors.Is(err, ErrUnrecognized) {
			return observed, err
		}
		observed.PodmanConjunctiveVolumeFilters = len(versions) > 0
		for _, version := range versions {
			observed.PodmanConjunctiveVolumeFilters = observed.PodmanConjunctiveVolumeFilters && releasedPodmanSixOrNewer(version)
		}
		return observed, nil
	}
	observed.Flavor = flavor
	observed.ProbedDocker = err == nil && flavor == Docker
	return observed, err
}

func hasPodmanHeader(headers []string) bool {
	for _, header := range headers {
		for _, product := range strings.Fields(header) {
			if strings.HasPrefix(strings.ToLower(product), "libpod/") {
				return true
			}
		}
	}
	return false
}

var releasedPodmanVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func releasedPodmanSixOrNewer(version string) bool {
	match := releasedPodmanVersion.FindStringSubmatch(strings.TrimSpace(version))
	if match == nil {
		return false
	}
	major, err := strconv.ParseUint(match[1], 10, 64)
	return err == nil && major >= 6
}
