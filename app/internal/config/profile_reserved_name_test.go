package config

import "testing"

func TestValidateRejectsReservedProfileNames(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		want    string
	}{
		{name: "anonymous accounting key", profile: AnonymousProfile, want: `clients.profiles[0].name must not be "_anonymous"`},
		{name: "listener wildcard", profile: WildcardProfile, want: `clients.profiles[0].name must not be "*"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Clients.Profiles = []ClientProfileConfig{
				{
					Name:  tt.profile,
					Rules: []RuleConfig{{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
				},
			}
			assertValidationErrorContains(t, &cfg, tt.want)
		})
	}
}
