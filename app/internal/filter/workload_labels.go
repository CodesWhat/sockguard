package filter

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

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
	if r == nil || r.Method != http.MethodPost || r.URL == nil {
		return nil, false, nil
	}
	path := NormalizePath(r.URL.Path)
	var decode func(body []byte) ([]map[string]string, error)
	switch {
	case matchesContainerCreateInspection(path):
		decode = decodeDockerCreateLabels
	case matchesLibpodContainerCreateInspection(path):
		decode = decodeLibpodCreateLabels
	case isServiceWritePath(path):
		decode = decodeServiceLabels
	default:
		return nil, false, nil
	}

	body, err := readWorkloadBody(w, r)
	if err != nil {
		return nil, true, err
	}
	if len(body) == 0 {
		return nil, true, nil
	}
	sets, err = decode(body)
	if err != nil {
		return nil, true, fmt.Errorf("decode workload labels: %w", err)
	}
	return sets, true, nil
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

func decodeDockerCreateLabels(body []byte) ([]map[string]string, error) {
	var req struct {
		Labels map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	return []map[string]string{req.Labels}, nil
}

func decodeLibpodCreateLabels(body []byte) ([]map[string]string, error) {
	var req struct {
		Labels map[string]string `json:"labels"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	return []map[string]string{req.Labels}, nil
}

func decodeServiceLabels(body []byte) ([]map[string]string, error) {
	var req struct {
		Labels       map[string]string `json:"Labels"`
		TaskTemplate struct {
			ContainerSpec struct {
				Labels map[string]string `json:"Labels"`
			} `json:"ContainerSpec"`
		} `json:"TaskTemplate"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	return []map[string]string{req.TaskTemplate.ContainerSpec.Labels, req.Labels}, nil
}
