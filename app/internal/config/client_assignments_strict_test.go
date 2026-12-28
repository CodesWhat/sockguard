package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// loadEveryWay runs body through LoadBytes, Load and the loader hot reload uses.
func loadEveryWay(t *testing.T, body string) map[string]error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, bytesErr := LoadBytes([]byte(body))
	_, fileErr := Load(path)
	_, _, reloadErr := LoadWithDataRequired(path)
	return map[string]error{"LoadBytes": bytesErr, "Load": fileErr, "LoadWithDataRequired": reloadErr}
}

func requireRefused(t *testing.T, body string, want ...string) {
	t.Helper()
	for source, err := range loadEveryWay(t, body) {
		if err == nil {
			t.Errorf("%s accepted:\n%s", source, body)
			continue
		}
		for _, part := range want {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("%s error = %v, want it to contain %q", source, err, part)
			}
		}
	}
}

func requireLoads(t *testing.T, body string) {
	t.Helper()
	for source, err := range loadEveryWay(t, body) {
		if err != nil {
			t.Errorf("%s refused:\n%s\n%v", source, body, err)
		}
	}
}

func TestLoadRefusesUnknownKeysInClientAssignments(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, body, want string }{
		{
			"source ip",
			"clients:\n  source_ip_profiles:\n    - profile: a\n      cidrs: [10.0.0.0/8]\n      cidr: [10.0.0.1/32]\n",
			`clients.source_ip_profiles[0]: unknown key "cidr"`,
		},
		{
			"client certificate",
			"clients:\n  client_certificate_profiles:\n    - profile: a\n      common_names: [x]\n      dns_name: [y]\n",
			`clients.client_certificate_profiles[0]: unknown key "dns_name"`,
		},
		{
			"unix peer",
			"clients:\n  unix_peer_profiles:\n    - profile: a\n      uid: [1000]\n      gids: [100]\n",
			`clients.unix_peer_profiles[0]: unknown key "uid"`,
		},
		{
			"second entry",
			"clients:\n  unix_peer_profiles:\n    - {profile: a, uids: [1]}\n    - {profile: b, uids: [2], pid: [3]}\n",
			`clients.unix_peer_profiles[1]: unknown key "pid"`,
		},
		{
			"header credential profile",
			"clients:\n  header_credential_profiles:\n    - profile: a\n      profiles: b\n",
			`clients.header_credential_profiles[0]: unknown key "profiles"`,
		},
		{
			"nested credential",
			"clients:\n  header_credential_profiles:\n    - profile: a\n      credentials:\n        - {id: one}\n        - {id: two, expire: \"2027-04-15T00:00:00Z\"}\n",
			`clients.header_credential_profiles[0].credentials[1]: unknown key "expire"`,
		},
		{
			"single credential map",
			"clients:\n  header_credential_profiles:\n    profile: a\n    credentials: {id: one, expiry: \"2027-04-15T00:00:00Z\"}\n",
			`clients.header_credential_profiles[0].credentials[0]: unknown key "expiry"`,
		},
		{
			"unknown null value",
			"clients:\n  unix_peer_profiles:\n    - {profile: a, gids: [100], uid: null}\n",
			`unknown key "uid"`,
		},
		{
			"unknown empty map value",
			"clients:\n  unix_peer_profiles:\n    - {profile: a, gids: [100], uid: {}}\n",
			`unknown key "uid"`,
		},
		{
			"upper case",
			"CLIENTS:\n  Unix_Peer_Profiles:\n    - {Profile: a, GIDS: [100], UID: [1000]}\n",
			`clients.unix_peer_profiles[0]: unknown key "UID"`,
		},
		{
			"single map entry",
			"clients:\n  unix_peer_profiles: {profile: a, gids: [100], uid: 1000}\n",
			`clients.unix_peer_profiles[0]: unknown key "uid"`,
		},
		{
			"dotted list key",
			"clients.unix_peer_profiles:\n  - {profile: a, gids: [100], uid: 1000}\n",
			`clients.unix_peer_profiles[0]: unknown key "uid"`,
		},
		{
			"merged from an anchor",
			"x-peer: &peer\n  uid: [1000]\nclients:\n  unix_peer_profiles:\n    - <<: *peer\n      profile: a\n      gids: [100]\n",
			`clients.unix_peer_profiles[0]: unknown key "uid"`,
		},
		{
			"non-string key",
			"clients:\n  unix_peer_profiles:\n    - {profile: a, gids: [100], 1000: uid}\n",
			`clients.unix_peer_profiles[0]: unknown key "1000"`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			requireRefused(t, test.body, test.want)
		})
	}
}

func TestLoadRefusesEmptySelectors(t *testing.T) {
	t.Parallel()

	for list, selectors := range map[string][]string{
		"unix_peer_profiles":          {"uids", "gids", "pids"},
		"client_certificate_profiles": {"common_names", "dns_names", "ip_addresses", "uri_sans", "spiffe_ids", "public_key_sha256_pins"},
	} {
		for _, selector := range selectors {
			for _, value := range []string{"", ` ""`, " []", " {}", " null", " ~"} {
				t.Run(list+"/"+selector+"/"+value, func(t *testing.T) {
					t.Parallel()
					requireRefused(t,
						"clients:\n  "+list+":\n    - profile: a\n      "+selector+":"+value+"\n",
						"clients."+list+"[0]: \""+selector+"\" is empty; remove the key or give it a value")
				})
			}
		}
	}

	for name, body := range map[string]string{
		"beside another selector":  "clients:\n  unix_peer_profiles:\n    - {profile: a, uids: [], gids: [100]}\n",
		"upper case":               "clients:\n  unix_peer_profiles:\n    - {profile: a, UIDs: [], gids: [100]}\n",
		"single map entry":         "clients:\n  unix_peer_profiles: {profile: a, uids: null, gids: [100]}\n",
		"single map entry, empty":  "clients:\n  unix_peer_profiles: {profile: a, uids: {}, gids: [100]}\n",
		"beside another cert list": "clients:\n  client_certificate_profiles:\n    - {profile: a, common_names: [x], dns_names: \"\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireRefused(t, body, "is empty; remove the key or give it a value")
		})
	}
}

// Viper keeps or drops a dotted key that reaches into an entry depending on map
// order, so the first of these matched any uid in group 1 on about half of loads.
func TestLoadRefusesDottedKeysInsideClientAssignments(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ body, want string }{
		"beside the list": {
			"clients:\n  unix_peer_profiles: {profile: p, gids: [1]}\nclients.unix_peer_profiles.uids: [3]\n",
			`clients.unix_peer_profiles: dotted key "clients.unix_peer_profiles.uids" isn't supported`,
		},
		"every field": {
			"clients.unix_peer_profiles.profile: p\nclients.unix_peer_profiles.uids: [3]\n",
			`dotted key "clients.unix_peer_profiles.profile" isn't supported`,
		},
		"under clients": {
			"clients:\n  Source_IP_Profiles.cidrs: [10.0.0.0/8]\n",
			`clients.source_ip_profiles: dotted key "Source_IP_Profiles.cidrs" isn't supported`,
		},
		"certificate": {
			"clients.client_certificate_profiles.common_names: [x]\n",
			"clients.client_certificate_profiles: dotted key",
		},
		"nested credential": {
			"clients.header_credential_profiles.credentials.expires: \"2027-04-15T00:00:00Z\"\n",
			"clients.header_credential_profiles: dotted key",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireRefused(t, test.body, test.want, "write the entries as a YAML list")
		})
	}
}

func TestLoadKeepsValidClientAssignments(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"every list": `clients:
  source_ip_profiles:
    - {profile: a, cidrs: [10.0.0.0/8]}
  client_certificate_profiles:
    - profile: a
      common_names: [x]
      dns_names: [y]
      ip_addresses: [10.0.0.1]
      uri_sans: ["urn:x"]
      spiffe_ids: ["spiffe://example/x"]
      public_key_sha256_pins: [abc]
  unix_peer_profiles:
    - {profile: a, uids: [1], gids: [2], pids: [3]}
    - {profile: b, gids: "100"}
  header_credential_profiles:
    - profile: a
      credentials:
        - {id: one, sha256: abc, expires: 2027-04-15T00:00:00Z}
        - {id: two, sha256: def, expires: null}
`,
		"any letter case":                        "Clients:\n  UNIX_PEER_PROFILES:\n    - {Profile: a, UIDs: [1], GIDs: [2]}\n  Header_Credential_Profiles:\n    - {Profile: a, Credentials: [{ID: one, SHA256: abc, Expires: \"2027-04-15T00:00:00Z\"}]}\n",
		"single map entry":                       "clients:\n  unix_peer_profiles: {profile: a, uids: 1000}\n",
		"empty lists":                            "clients:\n  source_ip_profiles: []\n  client_certificate_profiles: null\n  unix_peer_profiles:\n  header_credential_profiles: {}\n",
		"unknown key elsewhere still only warns": "clients:\n  nope: 1\n  profiles:\n    - {name: a, nope: 1}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireLoads(t, body)
		})
	}
}

var socketOwnerBlocks = map[string]struct{ prefix, format string }{
	"listen":       {"listen", "listen:\n  %s: %s\n"},
	"admin.listen": {"admin.listen", "admin:\n  listen:\n    %s: %s\n"},
	"listeners":    {"listeners[0]", "listeners:\n  - name: a\n    %s: %s\n"},
}

func TestLoadRefusesSocketOwnersThatAreNotIntegers(t *testing.T) {
	t.Parallel()

	for block, shape := range socketOwnerBlocks {
		for _, field := range []string{"socket_uid", "socket_gid"} {
			for _, test := range []struct{ value, found string }{
				{`""`, "blank"},
				{`"  "`, "blank"},
				{"false", "false"},
				{"true", "true"},
				{"0.5", "0.5"},
				{"-1.5", "-1.5"},
			} {
				t.Run(block+"/"+field+"/"+test.value, func(t *testing.T) {
					t.Parallel()
					requireRefused(t, fmt.Sprintf(shape.format, field, test.value),
						"'"+shape.prefix+"."+field+"' is "+test.found+", expected an integer")
				})
			}
		}
	}

	t.Run("upper case and dotted", func(t *testing.T) {
		t.Parallel()
		requireRefused(t, "Listen:\n  Socket_UID: \"\"\n", "'listen.socket_uid' is blank")
		requireRefused(t, "listen.socket_gid: false\n", "'listen.socket_gid' is false")
	})
}

func TestLoadKeepsSocketOwnerForms(t *testing.T) {
	t.Parallel()

	for block, shape := range socketOwnerBlocks {
		for _, field := range []string{"socket_uid", "socket_gid"} {
			for _, test := range []struct {
				value string
				want  *int
			}{
				{"", nil},
				{"null", nil},
				{"0", new(0)},
				{"1000", new(1000)},
				{`"1000"`, new(1000)},
				{"1000.0", new(1000)},
			} {
				t.Run(block+"/"+field+"/"+test.value, func(t *testing.T) {
					t.Parallel()
					cfg, err := LoadBytes(fmt.Appendf(nil, shape.format, field, test.value))
					if err != nil {
						t.Fatal(err)
					}
					var listen ListenConfig
					switch block {
					case "listen":
						listen = cfg.Listen
					case "admin.listen":
						listen = cfg.Admin.Listen.ListenConfig
					case "listeners":
						listen = cfg.Listeners[0].ListenConfig
					}
					got := listen.SocketUID
					if field == "socket_gid" {
						got = listen.SocketGID
					}
					if !reflect.DeepEqual(got, test.want) {
						t.Errorf("%s = %v, want %v", field, got, test.want)
					}
				})
			}
		}
	}
}

func TestLoadSocketOwnerEnvOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  socket_uid: 1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An empty variable is unset, so the file's value stands.
	for value, want := range map[string]int{"2000": 2000, "0": 0, "": 1000} {
		t.Setenv("SOCKGUARD_LISTEN_SOCKET_UID", value)
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("env %q: %v", value, err)
		}
		if cfg.Listen.SocketUID == nil || *cfg.Listen.SocketUID != want {
			t.Errorf("env %q: socket_uid = %v, want %d", value, cfg.Listen.SocketUID, want)
		}
	}
	t.Setenv("SOCKGUARD_LISTEN_SOCKET_UID", " ")
	if _, err := Load(path); err == nil {
		t.Error("Load accepted a blank SOCKGUARD_LISTEN_SOCKET_UID")
	}
}

func TestShippedConfigsLoad(t *testing.T) {
	files := []string{"../../../benchmarks/config.yaml"}
	for _, root := range []string{"../../configs", "../../../examples"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := entry.Name()
			if !entry.IsDir() && filepath.Ext(name) == ".yaml" && (root == "../../configs" || strings.HasPrefix(name, "sockguard")) {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range files {
		if _, err := Load(file); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
}
