package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

var credentialTestNow = time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)

func runCredentialCmd(t *testing.T, build func() *cobra.Command, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	prev := credentialNow
	credentialNow = func() time.Time { return credentialTestNow }
	t.Cleanup(func() { credentialNow = prev })

	var out, errOut bytes.Buffer
	cmd := build()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func runCredentialNewCmd(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return runCredentialCmd(t, newCredentialNewCmd, "", args...)
}

// secureTempDir returns a directory only the owner can reach, which is what
// --out insists on.
func secureTempDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func findCredentialInText(t *testing.T, out string) headercredential.Credential {
	t.Helper()
	for _, field := range strings.Fields(out) {
		field = strings.Trim(field, `",`)
		if strings.HasPrefix(field, headercredential.Prefix+"_") {
			cred, err := headercredential.Parse(field)
			if err != nil {
				t.Fatalf("printed credential does not parse: %v", err)
			}
			return cred
		}
	}
	t.Fatalf("no credential in output:\n%s", out)
	return headercredential.Credential{}
}

func TestCredentialNewRequiresOneExpiryChoice(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"none", []string{"--profile", "team-a"}, "choose exactly one"},
		{"valid-for and no-expiry", []string{"--profile", "team-a", "--valid-for", "90d", "--no-expiry"}, "choose exactly one"},
		{"expires and valid-for", []string{"--profile", "team-a", "--valid-for", "90d", "--expires", "2027-04-15T00:00:00Z"}, "choose exactly one"},
		{"all three", []string{"--profile", "team-a", "--valid-for", "90d", "--expires", "2027-04-15T00:00:00Z", "--no-expiry"}, "choose exactly one"},
		{"no profile", []string{"--no-expiry"}, `"profile" not set`},
		{"valid-for only", []string{"--profile", "team-a", "--valid-for", "90d"}, ""},
		{"expires only", []string{"--profile", "team-a", "--expires", "2027-04-15T00:00:00+02:00"}, ""},
		{"no-expiry only", []string{"--profile", "team-a", "--no-expiry"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := runCredentialNewCmd(t, tc.args...)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if stdout != "" {
				t.Fatalf("a refused command printed %q", stdout)
			}
		})
	}
}

func TestCredentialNewTextOutputVerifiesAgainstItsDigest(t *testing.T) {
	stdout, stderr, err := runCredentialNewCmd(t, "--profile", "team-a", "--id", "team-a-2027q1", "--valid-for", "90d")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty", stderr)
	}
	cred := findCredentialInText(t, stdout)
	if cred.ID != "team-a-2027q1" {
		t.Fatalf("id = %q", cred.ID)
	}
	wantExpiry := credentialTestNow.Add(90 * 24 * time.Hour).Format(time.RFC3339)
	for _, want := range []string{
		"clients:\n  header_credential_profiles:\n",
		`- profile: "team-a"`,
		`- id: "team-a-2027q1"`,
		`sha256: "` + cred.DigestHex() + `"`,
		`expires: "` + wantExpiry + `"`,
		`"HttpHeaders"`,
		`"` + headercredential.HeaderName + `": "` + cred.Wire() + `"`,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output missing %q:\n%s", want, stdout)
		}
	}
	// The printed Docker config line is valid JSON carrying the credential.
	var docker struct {
		HTTPHeaders map[string]string `json:"HttpHeaders"`
	}
	for _, line := range strings.Split(stdout, "\n") {
		if strings.Contains(line, `"HttpHeaders"`) {
			if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &docker); err != nil {
				t.Fatalf("client snippet is not JSON: %v", err)
			}
		}
	}
	if docker.HTTPHeaders[headercredential.HeaderName] != cred.Wire() {
		t.Fatalf("client snippet = %v", docker.HTTPHeaders)
	}
	// The printed digest verifies the printed credential through the package.
	if got := headercredential.Digest(cred.Wire()); got != cred.Digest() {
		t.Fatal("package digest disagrees with the printed credential")
	}
}

func TestCredentialNewNoExpiryOmitsExpires(t *testing.T) {
	stdout, _, err := runCredentialNewCmd(t, "--profile", "team-a", "--no-expiry")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, "expires:") {
		t.Fatalf("a non-expiring credential printed an expiry:\n%s", stdout)
	}
	if cred := findCredentialInText(t, stdout); !headercredential.ValidID(cred.ID) || len(cred.ID) != 10 {
		t.Fatalf("default id = %q, want 10 valid characters", cred.ID)
	}
}

func TestCredentialNewJSONShape(t *testing.T) {
	stdout, _, err := runCredentialNewCmd(t, "--profile", "team-a", "--id", "ci", "--expires", "2027-04-15T00:00:00+02:00", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, stdout)
	}
	if len(doc) != 4 {
		t.Fatalf("keys = %v, want credential, id, sha256, expires", doc)
	}
	cred, err := headercredential.Parse(doc["credential"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if doc["id"] != "ci" || cred.ID != "ci" {
		t.Fatalf("id = %v / %q", doc["id"], cred.ID)
	}
	if doc["sha256"] != cred.DigestHex() {
		t.Fatalf("sha256 = %v, want %s", doc["sha256"], cred.DigestHex())
	}
	if doc["expires"] != "2027-04-14T22:00:00Z" {
		t.Fatalf("expires = %v, want the instant in UTC", doc["expires"])
	}

	stdout, _, err = runCredentialNewCmd(t, "--profile", "team-a", "--no-expiry", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	doc = nil
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if v, ok := doc["expires"]; !ok || v != nil {
		t.Fatalf("no-expiry expires = %v (present %v), want null", v, ok)
	}
}

func TestCredentialNewOutFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not meaningful on windows")
	}
	dir := secureTempDir(t)
	path := filepath.Join(dir, "team-a.cred")

	stdout, stderr, err := runCredentialNewCmd(t, "--profile", "team-a", "--id", "team-a", "--valid-for", "30d", "--out", path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := headercredential.Parse(strings.TrimSuffix(string(data), "\n"))
	if err != nil {
		t.Fatalf("file content is not a credential: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", info.Mode().Perm())
	}
	for sink, content := range map[string]string{"stdout": stdout, "stderr": stderr} {
		if strings.Contains(content, cred.Secret) || strings.Contains(content, cred.Wire()) {
			t.Errorf("%s carries the credential while --out was given:\n%s", sink, content)
		}
	}
	if !strings.Contains(stdout, `sha256: "`+cred.DigestHex()+`"`) {
		t.Errorf("stdout lost the config entry:\n%s", stdout)
	}
	if !strings.Contains(stderr, path) {
		t.Errorf("stderr = %q, want it to name the file", stderr)
	}

	// JSON with --out names the file and keeps the credential out.
	jsonPath := filepath.Join(dir, "json.cred")
	jsonOut, _, err := runCredentialNewCmd(t, "--profile", "team-a", "--no-expiry", "--format", "json", "--out", jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &doc); err != nil {
		t.Fatal(err)
	}
	if _, has := doc["credential"]; has || doc["file"] != jsonPath {
		t.Fatalf("json with --out = %v, want a file and no credential", doc)
	}

	// An existing file is never overwritten.
	if _, _, err := runCredentialNewCmd(t, "--profile", "team-a", "--no-expiry", "--out", path); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrite err = %v, want an already-exists refusal", err)
	}
	if again, _ := os.ReadFile(path); !bytes.Equal(again, data) {
		t.Fatal("the existing credential file was modified")
	}
}

func TestCredentialNewOutRefusesLooseDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not meaningful on windows")
	}
	for _, mode := range []os.FileMode{0o750, 0o705, 0o755} {
		dir := filepath.Join(t.TempDir(), "loose")
		if err := os.Mkdir(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "cred")
		stdout, _, err := runCredentialNewCmd(t, "--profile", "team-a", "--no-expiry", "--out", path)
		if err == nil || !strings.Contains(err.Error(), "looser than 0700") {
			t.Fatalf("mode %04o: err = %v, want a loose-directory refusal", mode, err)
		}
		if _, statErr := os.Stat(path); statErr == nil {
			t.Fatalf("mode %04o: a credential file was created in a loose directory", mode)
		}
		if stdout != "" {
			t.Fatalf("mode %04o: stdout = %q", mode, stdout)
		}
	}
	if _, _, err := runCredentialNewCmd(t, "--profile", "team-a", "--no-expiry", "--out", filepath.Join(t.TempDir(), "missing", "cred")); err == nil {
		t.Fatal("a missing directory was accepted")
	}
}

func TestCredentialNewRejectsBadInputs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"bad id uppercase", []string{"--id", "Team", "--no-expiry"}, "not a valid credential id"},
		{"bad id underscore", []string{"--id", "a_b", "--no-expiry"}, "not a valid credential id"},
		{"bad id long", []string{"--id", strings.Repeat("a", 33), "--no-expiry"}, "not a valid credential id"},
		{"expires in the past", []string{"--expires", "2026-12-02T11:59:59Z"}, "not in the future"},
		{"expires now", []string{"--expires", "2026-12-02T12:00:00Z"}, "not in the future"},
		{"expires without offset", []string{"--expires", "2027-04-15T00:00:00"}, "RFC 3339"},
		{"expires date only", []string{"--expires", "2027-04-15"}, "RFC 3339"},
		{"valid-for zero", []string{"--valid-for", "0d"}, "positive"},
		{"valid-for negative", []string{"--valid-for", "-5d"}, "positive"},
		{"valid-for junk", []string{"--valid-for", "soon"}, "positive"},
		{"valid-for bare unit", []string{"--valid-for", "d"}, "positive"},
		{"valid-for too long", []string{"--valid-for", "36501d"}, "positive"},
		{"valid-for weeks too long", []string{"--valid-for", "5215w"}, "positive"},
		{"valid-for duration too long", []string{"--valid-for", "900000h"}, "positive"},
		{"format", []string{"--no-expiry", "--format", "yaml"}, "--format"},
		{"empty profile", []string{"--profile", " ", "--no-expiry"}, "--profile"},
		{"profile with newline", []string{"--profile", "a\nb", "--no-expiry"}, "control characters"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := tc.args
			if !containsArg(args, "--profile") {
				args = append([]string{"--profile", "team-a"}, args...)
			}
			stdout, _, err := runCredentialNewCmd(t, args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if stdout != "" {
				t.Fatalf("a refused command printed %q", stdout)
			}
		})
	}
}

func containsArg(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func TestParseCredentialValidFor(t *testing.T) {
	tests := []struct {
		in   string
		want time.Duration
	}{
		{"90d", 90 * 24 * time.Hour},
		{"1d", 24 * time.Hour},
		{"12w", 12 * 7 * 24 * time.Hour},
		{"720h", 720 * time.Hour},
		{"1h30m", 90 * time.Minute},
		{"36500d", 36500 * 24 * time.Hour},
	}
	for _, tc := range tests {
		got, err := parseCredentialValidFor(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("parseCredentialValidFor(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
}

func TestCredentialHash(t *testing.T) {
	cred, err := headercredential.Generate("team-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, stdin string }{
		{"no newline", cred.Wire()},
		{"newline", cred.Wire() + "\n"},
		{"crlf", cred.Wire() + "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := runCredentialCmd(t, newCredentialHashCmd, tc.stdin)
			if err != nil {
				t.Fatal(err)
			}
			if want := "id: team-a\nsha256: " + cred.DigestHex() + "\n"; stdout != want {
				t.Fatalf("stdout = %q, want %q", stdout, want)
			}
			if strings.Contains(stdout, cred.Secret) {
				t.Fatal("hash printed the secret")
			}
		})
	}
}

func TestCredentialHashRejectsMalformedWithoutEchoing(t *testing.T) {
	good, err := headercredential.Generate("team-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, stdin string }{
		{"empty", ""},
		{"password", "hunter2-secret-password"},
		{"uppercase hex", "sgc1_a_" + strings.ToUpper(good.Secret)},
		{"short secret", "sgc1_a_" + good.Secret[:63]},
		{"two lines", good.Wire() + "\n" + good.Wire() + "\n"},
		{"leading space", " " + good.Wire()},
		{"too long", strings.Repeat("a", 5000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := runCredentialCmd(t, newCredentialHashCmd, tc.stdin)
			if err == nil {
				t.Fatal("malformed input accepted")
			}
			if stdout != "" {
				t.Fatalf("stdout = %q, want nothing", stdout)
			}
			for _, sink := range []string{err.Error(), stderr} {
				if tc.stdin != "" && strings.Contains(sink, strings.TrimSpace(tc.stdin)) || strings.Contains(sink, good.Secret) {
					t.Fatalf("error output echoes the input: %q", sink)
				}
			}
		})
	}
}

func TestCredentialCommandIsRegistered(t *testing.T) {
	found := map[string]bool{}
	for _, c := range rootCmd.Commands() {
		if c.Name() == "credential" {
			for _, sub := range c.Commands() {
				found[sub.Name()] = true
			}
		}
	}
	if !found["new"] || !found["hash"] {
		t.Fatalf("credential subcommands = %v, want new and hash", found)
	}
}
