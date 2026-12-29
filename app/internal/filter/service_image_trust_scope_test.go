package filter

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Config validation refuses service image trust with no service-level registry
// scope. That is only safe while the service policy denies every image in that
// state, whatever allowed_images or image_trust's own registry fields say.
func TestServiceImageTrustWithoutRegistryScopeDenies(t *testing.T) {
	const image = "ghcr.io/org/app:1.0"
	for _, mode := range []string{"warn", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			policy := newServicePolicy(ServiceOptions{
				AllowedImages: []string{image},
				ImageTrust: ImageTrustOptions{
					Mode:               mode,
					AllowedSigningKeys: []SigningKeyOptions{{PEM: generateTestECDSAPEM(t)}},
					AllowAllRegistries: true,
					AllowOfficial:      true,
					AllowedRegistries:  []string{"ghcr.io"},
				},
			})
			if policy.imageTrust.initErr != nil {
				t.Fatal(policy.imageTrust.initErr)
			}
			body := `{"TaskTemplate":{"ContainerSpec":{"Image":"` + image + `"}}}`
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(body))
			reason, err := policy.inspect(slog.Default(), req, "/services/create")
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			if want := `registry "ghcr.io" is not allowlisted`; !strings.Contains(reason, want) {
				t.Fatalf("reason = %q, want substring %q", reason, want)
			}
		})
	}
}
