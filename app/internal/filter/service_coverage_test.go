package filter

import (
	"strings"
	"testing"
)

func TestServicePolicyDenyMountReasonStructuredTmpfsOptions(t *testing.T) {
	t.Parallel()

	tmpfs := func(options ...[]string) []serviceMount {
		return []serviceMount{{Type: "tmpfs", Source: "", TmpfsOptions: &serviceMountTmpfsOptions{Options: options}}}
	}
	tests := []struct {
		name      string
		allowPriv bool
		mounts    []serviceMount
		want      string
	}{
		{"empty option entry is malformed", false, tmpfs([]string{}), "malformed tmpfs mount option"},
		{"blank option key is malformed", false, tmpfs([]string{" "}), "malformed tmpfs mount option"},
		{"over-long option entry is malformed", false, tmpfs([]string{"size", "1m", "x"}), "malformed tmpfs mount option"},
		{"malformed is denied even when privileged options are allowed", true, tmpfs([]string{}), "malformed tmpfs mount option"},
		{"privileged option denied by default", false, tmpfs([]string{"exec"}), `tmpfs mount option "exec" is not allowed`},
		{"privileged option allowed by opt-in", true, tmpfs([]string{"exec"}), ""},
		{"restrictive option passes", false, tmpfs([]string{"noexec"}, []string{"size", "1m"}), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := servicePolicy{allowTmpfsPrivilegedOptions: tt.allowPriv}.denyMountReason(tt.mounts)
			if tt.want == "" {
				if got != "" {
					t.Fatalf("denyMountReason = %q, want allow", got)
				}
				return
			}
			if !strings.Contains(got, tt.want) || !strings.HasPrefix(got, "service denied:") {
				t.Fatalf("denyMountReason = %q, want service denial containing %q", got, tt.want)
			}
		})
	}
}
