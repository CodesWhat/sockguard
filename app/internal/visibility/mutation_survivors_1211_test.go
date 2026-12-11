package visibility

import (
	"encoding/json"
	"testing"
)

// A container list item whose network fields are not the daemon shape must not
// be decoded when the policy has no network axis: the network decoder only runs
// for a non-empty networks axis.
func TestContainerItemVisibleSkipsNetworkDecodeWithoutNetworkAxis(t *testing.T) {
	tests := []struct {
		name    string
		policy  *compiledPolicy
		raw     string
		want    bool
		wantErr bool
	}{
		{
			name:   "name axis only, malformed network settings",
			policy: mustCompile(t, nil, []string{"web"}, nil, nil),
			raw:    `{"Names":["/web"],"Image":"img","NetworkSettings":"not-an-object"}`,
			want:   true,
		},
		{
			name:   "image axis only, malformed networks array",
			policy: mustCompile(t, nil, nil, []string{"img"}, nil),
			raw:    `{"Names":["/web"],"Image":"img","Networks":"not-an-array"}`,
			want:   true,
		},
		{
			name:    "network axis set, malformed network settings is an error",
			policy:  mustCompile(t, nil, nil, nil, []string{"frontend"}),
			raw:     `{"Names":["/web"],"Image":"img","NetworkSettings":"not-an-object"}`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := containerItemVisibleByPatterns(json.RawMessage(tt.raw), tt.policy)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("visible = %v, want %v", got, tt.want)
			}
		})
	}
}
