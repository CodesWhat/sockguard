package upstreamflavor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ProbeDockerRootDir reads DockerRootDir from GET /info: the daemon's data
// root, which dockerd has already resolved through any symlinks. A missing,
// empty or relative value is an error, so a caller that needs the root to
// decide a bind's propagation fails closed instead of guessing.
func ProbeDockerRootDir(ctx context.Context, client *http.Client) (string, error) {
	body, err := fetchInfo(ctx, client, "upstream daemon root")
	if err != nil {
		return "", err
	}
	var payload struct {
		DockerRootDir json.RawMessage `json:"DockerRootDir"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("upstream daemon root: decode /info response: %w", err)
	}
	var root string
	if err := json.Unmarshal(payload.DockerRootDir, &root); err != nil {
		return "", errors.New("upstream daemon root: /info carries no string DockerRootDir")
	}
	if !strings.HasPrefix(root, "/") {
		return "", fmt.Errorf("upstream daemon root: /info reported DockerRootDir %q, not an absolute path", root)
	}
	return root, nil
}
