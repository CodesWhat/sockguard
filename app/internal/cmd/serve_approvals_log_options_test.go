package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// A log option a set_container_fields rule forces is part of the held body, so
// the approval page must hide its credential the same as a client's.
func TestApprovalPageHidesForcedLogCredential(t *testing.T) {
	const secret = "fixture-private-value"
	env := newApprovalsAdminEnv(t, func(cfg *config.Config) {
		cfg.RequestBody.ContainerCreate.AllowedLogDrivers = []string{"splunk"}
		cfg.RequestBody.ContainerCreate.AllowedLogEndpointOptions = []string{"splunk-url"}
		cfg.Mutations.Rules = []config.MutationRuleConfig{{
			ID:       "forced-logs",
			Surfaces: []string{"container_create"},
			SetContainerFields: &config.ContainerFieldsMutationConfig{LogConfig: &config.ContainerLogMutationConfig{
				Type: "splunk",
				Config: map[string]string{
					"splunk-token": secret,
					"splunk-url":   "https://" + secret + "@splunk.example:8088/in?key=" + secret,
					"splunk-index": "audit",
				},
			}},
		}}
	})

	status, id := env.hold(t)
	if status != http.StatusForbidden || id == "" {
		t.Fatalf("hold = %d id %q, want 403 with an approval id", status, id)
	}
	rec := adminDo(env.admin, http.MethodGet, "/admin/approvals/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("show = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Errorf("approval page shows a forced log credential: %s", rec.Body.String())
	}
	var shown struct {
		Render string `json:"render"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &shown); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, want := range []string{
		`HostConfig.LogConfig.Config["splunk-token"] = "<hidden>"`,
		`HostConfig.LogConfig.Config["splunk-url"] = "https://<hidden>@splunk.example:8088/in?key=<hidden>"`,
		`HostConfig.LogConfig.Config["splunk-index"] = "audit"`,
	} {
		if !strings.Contains(shown.Render, want) {
			t.Errorf("rendering is missing %s:\n%s", want, shown.Render)
		}
	}
}
