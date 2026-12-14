package filter

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// OpaqueWorkload identifies an operation whose created containers' labels
// cannot be read from the request.
type OpaqueWorkload uint8

const (
	InspectableWorkload OpaqueWorkload = iota
	KubeWorkload
	CheckpointWorkload
)

// SubmittedWorkload is what a workload-creating request asks the daemon to
// build, as far as the client ACL delegation check needs it.
type SubmittedWorkload struct {
	// Labels are the label maps the request submits. For a container or pod
	// create there is exactly one, and it is what the daemon layers over the
	// image's baked labels. A service carries two (see SubmittedWorkloadLabels).
	Labels []map[string]string
	// Image is the image reference a container create (or a pod's infra
	// image) names, or "" when it names none. The daemon copies that image's
	// labels onto the child's Config.Labels beneath Labels, so a caller that
	// can build or pull an image can bake ACL labels into it.
	Image string
	// Opaque identifies an operation whose child labels cannot be read.
	// Its body is not read.
	Opaque OpaqueWorkload
	// Service marks a Swarm service create or update. The task containers
	// inherit labels from an image the nodes pull, which this request's
	// labels and Image cannot show, so the image's baked labels are unknown.
	Service bool
	// JoinsNetNS marks a container or pod create that joins an existing
	// network namespace: a Docker NetworkMode of "container:<id>" or
	// "ns:<path>", a libpod netns of mode "container" or "path", or a libpod
	// container create into a pod. The child
	// then shares that namespace's addresses, so its requests reach Sockguard
	// from the same source IP as the target.
	JoinsNetNS bool
}

// joinsNetNSMode reports whether a Docker NetworkMode names another
// container's or a path's network namespace.
func joinsNetNSMode(mode string) bool {
	mode = strings.ToLower(strings.TrimSpace(mode))
	return strings.HasPrefix(mode, "container:") || strings.HasPrefix(mode, "ns:")
}

// submittedNetNS is the libpod namespace object ({"nsmode":"container","value":"x"}).
type submittedNetNS struct {
	NSMode string `json:"nsmode"`
}

func (n submittedNetNS) joins() bool {
	switch strings.ToLower(strings.TrimSpace(n.NSMode)) {
	case "container", "path":
		return true
	}
	return false
}

// SubmittedWorkloadLabels returns the label maps a workload-creating request
// asks the daemon to store, so a caller's own client ACL can be compared with
// the ACL labels it is handing to a new workload. It covers POST
// /containers/create, POST /libpod/containers/create and the Swarm service
// create and update writes. A request that is none of those returns
// applies=false and is not read.
//
// A service carries labels in two places. The task container's labels
// (TaskTemplate.ContainerSpec.Labels) are what the daemon stamps on every
// task container, so they are the ones a label ACL later trusts. The
// service's own labels are returned as well so neither spelling is left
// unexamined. The maps are returned separately because one label key may
// appear in both with different values.
//
// The body is read with the same cap, ambiguous-key refusal and read deadline
// the policy inspectors use, and is put back so the rest of the chain sees the
// untouched request. Decoding goes through encoding/json, whose
// case-insensitive field match is the one the daemon applies, so a spelling the
// daemon would read as Labels is read here too. A body that cannot be read or
// decoded returns an error: the caller cannot tell what the daemon would store
// and has to fail closed.
func SubmittedWorkloadLabels(w http.ResponseWriter, r *http.Request) (sets []map[string]string, applies bool, err error) {
	spec, applies, err := SubmittedWorkloadSpec(w, r)
	if !applies || spec.Opaque != InspectableWorkload {
		return nil, false, nil
	}
	return spec.Labels, true, err
}

// SubmittedWorkloadSpec is SubmittedWorkloadLabels plus the image a container
// create names and a flag for requests whose labels cannot be read at all. It
// also covers POST /libpod/pods/create (the pod's labels and its infra image)
// and recognizes kube play and libpod container restore as opaque
// without reading their bodies. Everything else about the body
// handling is as documented on SubmittedWorkloadLabels.
func SubmittedWorkloadSpec(w http.ResponseWriter, r *http.Request) (spec SubmittedWorkload, applies bool, err error) {
	if r == nil || r.Method != http.MethodPost || r.URL == nil {
		return SubmittedWorkload{}, false, nil
	}
	path := NormalizePath(r.URL.Path)
	var decode func(body []byte) (SubmittedWorkload, error)
	service := false
	switch {
	case hookOf(http.MethodPost, path) == route.HookContainerCreate:
		decode = decodeDockerCreateWorkload
	case hookOf(http.MethodPost, path) == route.HookLibpodContainerCreate:
		decode = decodeLibpodCreateWorkload
	case isLibpodPodCreatePath(path):
		decode = decodeLibpodPodCreateWorkload
	case isLibpodPlayKubeCreatePath(path):
		return SubmittedWorkload{Opaque: KubeWorkload}, true, nil
	case isLibpodContainerRestorePath(path):
		return SubmittedWorkload{Opaque: CheckpointWorkload}, true, nil
	case isServiceWritePath(path):
		decode = decodeServiceWorkload
		service = true
	default:
		return SubmittedWorkload{}, false, nil
	}

	body, err := readWorkloadBody(w, r)
	if err != nil {
		return SubmittedWorkload{}, true, err
	}
	if len(body) == 0 {
		return SubmittedWorkload{Service: service}, true, nil
	}
	spec, err = decode(body)
	if err != nil {
		return SubmittedWorkload{}, true, fmt.Errorf("decode workload labels: %w", err)
	}
	spec.Service = service
	return spec, true, nil
}

// StampWorkloadCreateLabel writes a proxy-managed label after admission has
// validated a Docker container, libpod container or libpod pod create.
func StampWorkloadCreateLabel(w http.ResponseWriter, r *http.Request, key, value string) error {
	path := NormalizePath(r.URL.Path)
	var field string
	switch {
	case hookOf(http.MethodPost, path) == route.HookContainerCreate:
		field = "Labels"
	case hookOf(http.MethodPost, path) == route.HookLibpodContainerCreate, isLibpodPodCreatePath(path):
		field = "labels"
	default:
		return fmt.Errorf("route does not accept workload create labels")
	}
	body, err := readWorkloadBody(w, r)
	if err != nil {
		return err
	}
	doc, err := parseMutationDocument(body, mutationMaxNodes(len(body)))
	if err != nil {
		return err
	}
	labels, err := NestedObject(doc, field)
	if err != nil {
		return err
	}
	labels[key] = value
	final, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if len(final) > maxContainerCreateBodyBytes {
		return &bodyTooLargeError{limit: maxContainerCreateBodyBytes}
	}
	replaceRequestBody(r, final)
	return nil
}

// readWorkloadBody reads the request body under the slowloris deadline the
// filter's own inspectors use. The deadline is cleared afterwards because a
// lingering one can cut a proxied response short.
func readWorkloadBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	if w != nil {
		rc := http.NewResponseController(w)
		// ErrNotSupported (httptest, custom writers) just means no deadline.
		if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err == nil {
			defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		}
	}
	body, err := readBoundedBody(r, maxContainerCreateBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("read workload body: %w", err)
	}
	return body, nil
}

func decodeDockerCreateWorkload(body []byte) (SubmittedWorkload, error) {
	var req struct {
		Image      string            `json:"Image"`
		Labels     map[string]string `json:"Labels"`
		HostConfig struct {
			NetworkMode string `json:"NetworkMode"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return SubmittedWorkload{}, err
	}
	return SubmittedWorkload{Labels: []map[string]string{req.Labels}, Image: req.Image, JoinsNetNS: joinsNetNSMode(req.HostConfig.NetworkMode)}, nil
}

func decodeLibpodCreateWorkload(body []byte) (SubmittedWorkload, error) {
	var req struct {
		Image  string            `json:"image"`
		Labels map[string]string `json:"labels"`
		NetNS  submittedNetNS    `json:"netns"`
		Pod    string            `json:"pod"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return SubmittedWorkload{}, err
	}
	// Joining a pod shares the pod's infra namespaces, network included.
	return SubmittedWorkload{Labels: []map[string]string{req.Labels}, Image: req.Image, JoinsNetNS: req.NetNS.joins() || strings.TrimSpace(req.Pod) != ""}, nil
}

func decodeLibpodPodCreateWorkload(body []byte) (SubmittedWorkload, error) {
	var req struct {
		InfraImage string            `json:"infra_image"`
		Labels     map[string]string `json:"labels"`
		NetNS      submittedNetNS    `json:"netns"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return SubmittedWorkload{}, err
	}
	return SubmittedWorkload{Labels: []map[string]string{req.Labels}, Image: req.InfraImage, JoinsNetNS: req.NetNS.joins()}, nil
}

func decodeServiceWorkload(body []byte) (SubmittedWorkload, error) {
	var req struct {
		Labels       map[string]string `json:"Labels"`
		TaskTemplate struct {
			ContainerSpec struct {
				Labels map[string]string `json:"Labels"`
			} `json:"ContainerSpec"`
		} `json:"TaskTemplate"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return SubmittedWorkload{}, err
	}
	return SubmittedWorkload{Labels: []map[string]string{req.TaskTemplate.ContainerSpec.Labels, req.Labels}}, nil
}
