package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

func TestOwnerScopesCarryImplicitVolumes(t *testing.T) {
	create := config.OwnershipImplicitVolumesCreate
	deny := config.OwnershipImplicitVolumesDeny
	cfg := config.Defaults()
	cfg.Ownership.Owner = "root"
	cfg.Ownership.ImplicitVolumes = create
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{Name: "strict", Ownership: config.ClientProfileOwnershipConfig{ImplicitVolumes: &deny}},
		{Name: "inherit"},
	}

	scopes := newOwnerScopes(&cfg)
	root := scopes.keyFor("", false).options(&cfg, upstreamflavor.Capabilities{})
	if root.ImplicitVolumes != ownership.ImplicitVolumesCreate {
		t.Errorf("root ImplicitVolumes = %q, want %q", root.ImplicitVolumes, ownership.ImplicitVolumesCreate)
	}
	if got := scopes.keyFor("inherit", true).options(&cfg, upstreamflavor.Capabilities{}).ImplicitVolumes; got != ownership.ImplicitVolumesCreate {
		t.Errorf("inheriting profile ImplicitVolumes = %q, want create", got)
	}
	if got := scopes.keyFor("strict", true).options(&cfg, upstreamflavor.Capabilities{}).ImplicitVolumes; got != deny {
		t.Errorf("strict profile ImplicitVolumes = %q, want deny", got)
	}
	if config.OwnershipImplicitVolumesCreate != ownership.ImplicitVolumesCreate {
		t.Errorf("config and ownership disagree on the create value")
	}
}
