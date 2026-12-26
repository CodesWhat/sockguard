package cmd

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// A profile's request_body.image_load limits are its own: they apply in place
// of the top-level ones, in both directions.
func TestImageLoadLimitsFollowTheClientProfile(t *testing.T) {
	t.Parallel()
	archive := imageLoadChainArchive(t, nil, "mine/new:v2")
	under := int64(len(archive)) - 1
	tests := []struct {
		name         string
		top, profile int64
		wantStatus   int
	}{
		{name: "profile lowers the limit", profile: under, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "profile does not inherit a lower top-level limit", top: under, wantStatus: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			daemon := newImageLoadChainDaemon()
			addr := newImageNameChain(t, daemon, func(cfg *config.Config) {
				cfg.RequestBody.ImageLoad.MaxBodyBytes = tt.top
				cfg.Clients.DefaultProfile = "loader"
				cfg.Clients.Profiles = []config.ClientProfileConfig{{
					Name: "loader",
					RequestBody: config.RequestBodyConfig{ImageLoad: config.ImageLoadRequestBodyConfig{
						AllowAllRegistries: true, MaxBodyBytes: tt.profile,
					}},
					Rules: []config.RuleConfig{
						{Match: config.MatchConfig{Method: http.MethodPost, Path: "/images/load"}, Action: "allow"},
						{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
					},
				}}
			})
			runImageNameChainStep(t, addr, daemon, imageNameChainStep{
				name: tt.name, target: "/v1.45/images/load", body: archive,
				contentType: "application/x-tar", wantStatus: tt.wantStatus,
			})
		})
	}
}
