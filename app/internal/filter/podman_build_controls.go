package filter

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/queryparam"
)

var podmanRunControlNames = []string{
	"nsoptions", "addcaps", "devices", "securityopt", "seccomp", "apparmor",
	"labelopts", "idmappingoptions", "groupadd", "cgroupparent", "ulimits",
	"shmsize", "dnsservers", "dnssearch", "dnsoptions", "from", "extrahosts", "isolation",
	"sbom-scanner-command", "sbom-scanner-image",
}

// podmanSBOMOutputParams are the SBOM query parameters that make Podman's
// builder write a file at a path on the daemon host.
var podmanSBOMOutputParams = []string{
	"sbom-output", "sbom-purl-output", "sbom-image-output", "sbom-image-purl-output",
}

// podmanSBOMParams is every `sbom-*` parameter Podman's build handler reads
// (Podman 5.8.6, pkg/api/handlers/compat/images_build.go). Any other key
// spelled like one is refused, so a parameter a later Podman adds can't slip
// past a list that predates it.
var podmanSBOMParams = []string{
	"sbom-scanner-image", "sbom-scanner-command", "sbom-output", "sbom-purl-output",
	"sbom-image-output", "sbom-image-purl-output", "sbom-merge-strategy",
}

// KnownPodmanBuildControl validates the exact, versioned query-key grants.
func KnownPodmanBuildControl(name string) bool { return slices.Contains(podmanRunControlNames, name) }

type podmanBuildNamespace struct {
	Name string
	Host bool
	Path string
}

func privateBuildNetwork(raw string) bool {
	var namespaces []podmanBuildNamespace
	if json.Unmarshal([]byte(raw), &namespaces) != nil {
		return false
	}
	found := false
	for _, ns := range namespaces {
		if ns.Name == "network" {
			if ns.Host || ns.Path != "" {
				return false
			}
			found = true
		}
	}
	return found
}

func privateNetworkOnly(raw string) bool {
	var namespaces []podmanBuildNamespace
	if json.Unmarshal([]byte(raw), &namespaces) != nil || len(namespaces) == 0 {
		return false
	}
	for _, ns := range namespaces {
		if ns.Name != "network" || ns.Host || ns.Path != "" {
			return false
		}
	}
	return true
}

func (p buildPolicy) inspectPodmanRunControls(query url.Values, podman bool) string {
	if !podman {
		return ""
	}
	if !p.allowHostNetwork {
		raw, _, ok := queryparam.Scalar(query, "nsoptions")
		isolation, _, isolationOK := queryparam.Scalar(query, "isolation")
		switch isolation {
		case "0":
			isolation = ""
		case "1":
			isolation = "oci"
		case "3":
			isolation = "rootless"
		}
		if !ok || !isolationOK || !privateBuildNetwork(raw) || (isolation != "" && isolation != "oci" && isolation != "rootless") {
			return "build denied: host network mode is not allowed: RUN-enabled Podman builds require an explicit private network namespace"
		}
	}
	for _, key := range podmanRunControlNames {
		values, ok := queryparam.List(query, key)
		if !ok || len(values) > 1 {
			return ambiguousQueryReason("build", key)
		}
		if len(values) == 0 {
			continue
		}
		if key == "nsoptions" && privateNetworkOnly(values[0]) {
			continue
		}
		if _, allowed := p.allowedPodmanControls[key]; !allowed {
			return fmt.Sprintf("build denied: RUN control %q requires an allowed_podman_controls grant", key)
		}
	}
	return ""
}

// hasSBOMPrefix reports whether key starts with "sbom-" under the same
// strings.EqualFold folding gorilla/schema uses, so U+017F (the long s) counts.
// It compares the first five runes, since a folded spelling isn't five bytes.
func hasSBOMPrefix(key string) bool {
	runes := []rune(key)
	return len(runes) >= 5 && strings.EqualFold(string(runes[:5]), "sbom-")
}

// inspectPodmanSBOMControls gates the `sbom-*` parameters Podman's build
// handler turns into buildah SBOM scan options. The scanner image and command
// start a container and run commands in it, so they are RUN by another name,
// and the four output parameters write files to daemon-host paths. Podman
// decodes them with gorilla/schema, so every spelling is matched with
// strings.EqualFold. The scanner image and command also need their
// allowed_podman_controls grant, checked by inspectPodmanRunControls once RUN
// is allowed.
func (p buildPolicy) inspectPodmanSBOMControls(query url.Values) string {
	for key := range query {
		if !hasSBOMPrefix(key) {
			continue
		}
		known := false
		for _, name := range podmanSBOMParams {
			if strings.EqualFold(key, name) {
				known = true
				break
			}
		}
		if !known {
			return "build denied: unknown Podman SBOM parameter"
		}
	}
	if !p.allowRunInstructions {
		if queryparam.Present(query, "sbom-scanner-command") {
			return "build denied: Podman SBOM scanner command runs commands in a container and requires allow_run_instructions"
		}
		if queryparam.Present(query, "sbom-scanner-image") {
			return "build denied: Podman SBOM scanner image starts a container and requires allow_run_instructions"
		}
	}
	if p.allowBlindWrites {
		return ""
	}
	for _, name := range podmanSBOMOutputParams {
		if queryparam.Present(query, name) {
			return "build denied: Podman SBOM output writes a daemon-host or in-image path and requires insecure_allow_body_blind_writes"
		}
	}
	return ""
}
