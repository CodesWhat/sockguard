package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteValidateRefusesWidenedClientConfig(t *testing.T) {
	for _, test := range []struct{ name, body, want string }{
		{
			"source ip key",
			"clients:\n  source_ip_profiles:\n    - {profile: a, cidrs: [10.0.0.0/8], cidr: [10.0.0.1/32]}\n",
			`clients.source_ip_profiles[0]: unknown key "cidr"`,
		},
		{
			"client certificate key",
			"clients:\n  client_certificate_profiles:\n    - {profile: a, common_names: [x], dns_name: [y]}\n",
			`clients.client_certificate_profiles[0]: unknown key "dns_name"`,
		},
		{
			"unix peer key",
			"clients:\n  unix_peer_profiles:\n    - {profile: a, uid: [1000], gids: [100]}\n",
			`clients.unix_peer_profiles[0]: unknown key "uid"`,
		},
		{
			"credential key",
			"clients:\n  header_credential_profiles:\n    - {profile: a, credentials: [{id: one, expire: x}]}\n",
			`clients.header_credential_profiles[0].credentials[0]: unknown key "expire"`,
		},
		{
			"empty selector",
			"clients:\n  unix_peer_profiles:\n    - {profile: a, uids: \"\", gids: [100]}\n",
			`clients.unix_peer_profiles[0]: "uids" is empty`,
		},
		{"blank socket owner", "listen:\n  socket_uid: \"\"\n", "'listen.socket_uid' is blank"},
	} {
		t.Run(test.name, func(t *testing.T) {
			clearSockguardEnv(t)
			path := filepath.Join(t.TempDir(), "sockguard.yaml")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatal(err)
			}
			oldCfgFile := cfgFile
			cfgFile = path
			t.Cleanup(func() { cfgFile = oldCfgFile })

			stdout, _, err := executeRootCommand(t, "validate")
			if err == nil || !strings.Contains(err.Error(), "config load:") || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validate error = %v, want a config load error containing %q", err, test.want)
			}
			if strings.Contains(stdout, "validation passed") {
				t.Errorf("unexpected validation success:\n%s", stdout)
			}
		})
	}
}
