package upstreamflavor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

// maxInfoBodyBytes caps the /info body fetchInfo will read. Real
// responses run to tens of kilobytes; the limit stops a hostile or broken
// upstream from streaming into memory.
const maxInfoBodyBytes = 4 << 20

const infoURL = "http://docker/info"

// CgroupInfo is what GET /info says about the daemon's cgroup setup.
type CgroupInfo struct {
	// Version is CgroupVersion as the daemon reports it, "1" or "2".
	Version string
	// PrivateDefault is set when containers get a private cgroup namespace
	// unless they ask otherwise. dockerd reports name=cgroupns in
	// SecurityOptions only then.
	PrivateDefault bool
}

// ProbeCgroup reads CgroupVersion and SecurityOptions from one GET /info. The
// version is "1" or "2", and anything else is an error, so a caller that only
// grants on "1" fails closed when the version is unknown. An empty
// CgroupVersion is an error: dockerd omits the field only when it cannot
// tell, and an older daemon that predates the field is cgroup v1 only in
// practice but says nothing, which this package does not guess at. Missing or
// null SecurityOptions means no private default; any other shape than a list
// of strings is an error.
func ProbeCgroup(ctx context.Context, client *http.Client) (CgroupInfo, error) {
	body, err := fetchInfo(ctx, client, "upstream cgroup version")
	if err != nil {
		return CgroupInfo{}, err
	}
	var payload struct {
		CgroupVersion   json.RawMessage `json:"CgroupVersion"`
		SecurityOptions json.RawMessage `json:"SecurityOptions"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return CgroupInfo{}, fmt.Errorf("upstream cgroup version: decode /info response: %w", err)
	}
	var version string
	if err := json.Unmarshal(payload.CgroupVersion, &version); err != nil {
		return CgroupInfo{}, errors.New("upstream cgroup version: /info carries no string CgroupVersion")
	}
	if version != "1" && version != "2" {
		return CgroupInfo{}, fmt.Errorf("upstream cgroup version: /info reported unrecognized CgroupVersion %q", version)
	}
	var options []string
	if len(payload.SecurityOptions) > 0 {
		if err := json.Unmarshal(payload.SecurityOptions, &options); err != nil {
			return CgroupInfo{}, fmt.Errorf("upstream cgroup version: decode /info SecurityOptions: %w", err)
		}
	}
	info := CgroupInfo{Version: version}
	for _, option := range options {
		if slices.Contains(strings.Split(option, ","), "name=cgroupns") {
			info.PrivateDefault = true
		}
	}
	return info, nil
}

// fetchInfo reads the GET /info body, capped at maxInfoBodyBytes. subject
// prefixes every error so each caller keeps its own wording.
func fetchInfo(ctx context.Context, client *http.Client, subject string) ([]byte, error) {
	if client == nil {
		return nil, fmt.Errorf("%s: no upstream client", subject)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, infoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: build GET /info: %w", subject, err)
	}
	probeClient := *client
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := probeClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: GET /info: %w", subject, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: GET /info returned HTTP %d", subject, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInfoBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read /info response: %w", subject, err)
	}
	if len(body) > maxInfoBodyBytes {
		return nil, fmt.Errorf("%s: /info response exceeds %d bytes", subject, maxInfoBodyBytes)
	}
	return body, nil
}
