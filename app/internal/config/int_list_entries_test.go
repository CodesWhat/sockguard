package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func peerProfileYAML(field, value string) string {
	return fmt.Sprintf("clients:\n  unix_peer_profiles:\n    - profile: readonly\n      %s: %s\n", field, value)
}

// The weak decoder reads each of these entries as a number nobody wrote, mostly
// 0, which is root in uids and gids.
func TestLoadRefusesUnixPeerEntriesThatAreNotIntegers(t *testing.T) {
	t.Parallel()

	for _, field := range []string{"uids", "gids", "pids"} {
		for _, test := range []struct{ name, value, want string }{
			{"trailing dash", "\n        - 1000\n        -", "entry 2 is blank"},
			{"null", "[1000, null]", "entry 2 is blank"},
			{"empty string", `[""]`, "entry 1 is blank"},
			{"spaces", `["  "]`, "entry 1 is blank"},
			{"trailing comma", `"1000,"`, "entry 2 is blank"},
			{"only a comma", `","`, "entry 1 is blank"},
			{"false", "[false]", "entry 1 is false"},
			{"bare false", "false", "entry 1 is false"},
			{"true", "[true]", "entry 1 is true"},
			{"fraction", "[0.5]", "entry 1 is 0.5"},
			{"negative fraction", "[-1.5]", "entry 1 is -1.5"},
			{"bare fraction", "0.5", "entry 1 is 0.5"},
		} {
			t.Run(field+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				body := []byte(peerProfileYAML(field, test.value))
				path := filepath.Join(t.TempDir(), "sockguard.yaml")
				if err := os.WriteFile(path, body, 0o600); err != nil {
					t.Fatal(err)
				}
				_, bytesErr := LoadBytes(body)
				_, fileErr := Load(path)
				for source, err := range map[string]error{"LoadBytes": bytesErr, "Load": fileErr} {
					if err == nil {
						t.Errorf("%s accepted %s: %s", source, field, test.value)
					} else if !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), field) {
						t.Errorf("%s error = %v, want it to name %s and say %q", source, err, field, test.want)
					}
				}
			})
		}
	}
}

func TestLoadKeepsUnixPeerIntegerForms(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		value string
		want  []uint32
	}{
		{"[0, 1000]", []uint32{0, 1000}},
		{`["1000", "0"]`, []uint32{1000, 0}},
		{`"1000,1001"`, []uint32{1000, 1001}},
		{"1000", []uint32{1000}},
		{"[1000.0]", []uint32{1000}},
		{"[]", nil},
		{`""`, nil},
		{"", nil},
	} {
		t.Run(test.value, func(t *testing.T) {
			t.Parallel()
			cfg, err := LoadBytes([]byte(peerProfileYAML("uids", test.value)))
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.Clients.UnixPeerProfiles[0].UIDs
			if len(got) == 0 && len(test.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("uids = %v, want %v", got, test.want)
			}
		})
	}
}
