package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

// credentialNow is the clock the generator reads, replaced in tests.
var credentialNow = time.Now

const (
	credentialFormatText = "text"
	credentialFormatJSON = "json"

	// credentialMaxValidDays keeps --valid-for arithmetic far from overflow
	// and is longer than any credential should live.
	credentialMaxValidDays = 36500

	credentialFileMode os.FileMode = 0o600
)

var credentialCmd = &cobra.Command{
	Use:   "credential",
	Short: "Generate and inspect client header credentials",
	Long: `Generate and inspect the client credentials a client presents in the
X-Sockguard-Credential header.

A credential is sgc1_<id>_<64 hex>. Sockguard stores only its SHA-256 digest,
so the credential is shown once by "credential new" and cannot be recovered.
These commands never edit the config file.`,
}

func init() {
	credentialCmd.Args = credentialNoArgs
	credentialCmd.RunE = printCommandHelp
	credentialCmd.SilenceUsage = true
	credentialCmd.SetFlagErrorFunc(redactCredentialFlagError)
	credentialCmd.AddCommand(newCredentialNewCmd(), newCredentialHashCmd())
	rootCmd.AddCommand(credentialCmd)
}

type credentialNewOptions struct {
	profile  string
	id       string
	validFor string
	expires  string
	noExpiry bool
	out      string
	format   string
}

func newCredentialNewCmd() *cobra.Command {
	var opts credentialNewOptions
	cmd := &cobra.Command{
		Use:   "new",
		Short: "Generate a client credential and the config entry that admits it",
		Long: `Generate a credential for a client profile and print it once, with the YAML
entry to paste under clients.header_credential_profiles and the client-side
setting that presents it.

Choose the expiry deliberately: exactly one of --valid-for, --expires or
--no-expiry is required. --valid-for takes a number of days (90d), weeks (12w)
or a Go duration (720h). --expires takes an RFC 3339 time with an offset
(2027-04-15T00:00:00Z) and must be in the future.

--out FILE writes the credential to FILE (mode 0600, created exclusively, in a
directory that group and others cannot access) and keeps it off stdout.
--format json prints id, sha256, expires and the credential for scripts.`,
		Args: credentialNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCredentialNew(cmd, opts)
		},
	}
	cmd.SetFlagErrorFunc(redactCredentialFlagError)
	f := cmd.Flags()
	f.StringVar(&opts.profile, "profile", "", "client profile the credential selects (a clients.profiles name)")
	f.StringVar(&opts.id, "id", "", "public credential id (default: 10 random base32 characters)")
	f.StringVar(&opts.validFor, "valid-for", "", "lifetime from now, such as 90d, 12w or 720h")
	f.StringVar(&opts.expires, "expires", "", "expiry as an RFC 3339 time with an offset")
	f.BoolVar(&opts.noExpiry, "no-expiry", false, "issue a credential that never expires")
	f.StringVar(&opts.out, "out", "", "write the credential to this file (0600, exclusive) instead of stdout")
	f.StringVar(&opts.format, "format", credentialFormatText, "output format: text or json")
	_ = cmd.MarkFlagRequired("profile")
	return cmd
}

func newCredentialHashCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hash",
		Short: "Check a credential read from stdin and print its id and digest",
		Long: `Read one credential on stdin, check that it has the sgc1_<id>_<64 hex> shape,
and print its id and SHA-256 digest. It prints nothing secret. Use it to find
the config entry for a credential, or to hash one you generated yourself:

  echo "sgc1_myid_$(openssl rand -hex 32)" | sockguard credential hash`,
		Args: credentialNoArgs,
		RunE: runCredentialHash,
	}
	cmd.SetFlagErrorFunc(redactCredentialFlagError)
	return cmd
}

// redactCredentialFlagError replaces every flag parsing error with a fixed
// message. pflag quotes the offending value, so a credential pasted into
// --no-expiry=<credential>, or as an unknown flag name, would otherwise be
// echoed to stderr and into any log that captures it.
func redactCredentialFlagError(_ *cobra.Command, _ error) error {
	return errors.New("invalid flag: a flag was unknown, had a malformed value or was missing its value (flag values are never printed); run the command with --help for usage")
}

// credentialPathMarker is the prefix every credential carries. An --out path
// containing it is almost certainly a credential pasted into the wrong flag.
const credentialPathMarker = "sgc1_"

func looksLikeCredentialPath(path string) bool {
	return strings.Contains(path, credentialPathMarker)
}

// errCredentialLookingOutPath is what an --out failure says instead of the path
// when the path looks like a credential.
var errCredentialLookingOutPath = errors.New("--out failed; its value looks like a credential, so it is not shown. --out takes a file path, not a credential")

// credentialNoArgs refuses positional arguments with a fixed message. Cobra's
// own NoArgs error quotes the argument, and a credential pasted as an argument
// would be echoed back into the terminal and any log that captures it.
func credentialNoArgs(_ *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return errors.New("this command takes no positional arguments; a credential is never accepted as one, pipe it on stdin instead (credential hash reads stdin)")
}

type credentialJSON struct {
	Credential string  `json:"credential,omitempty"`
	File       string  `json:"file,omitempty"`
	ID         string  `json:"id"`
	SHA256     string  `json:"sha256"`
	Expires    *string `json:"expires"`
}

func runCredentialNew(cmd *cobra.Command, opts credentialNewOptions) error {
	if err := validateCredentialProfile(opts.profile); err != nil {
		return err
	}
	if opts.format != credentialFormatText && opts.format != credentialFormatJSON {
		return fmt.Errorf("--format must be %q or %q", credentialFormatText, credentialFormatJSON)
	}
	flags := cmd.Flags()
	// A supplied but empty --out would otherwise fall back to printing the
	// credential on stdout, the one place the caller asked it not to go.
	if flags.Changed("out") && strings.TrimSpace(opts.out) == "" {
		return errors.New("--out was given an empty path; name a file or leave --out off to print to stdout")
	}
	expiry, err := resolveCredentialExpiry(opts, flags.Changed("valid-for"), flags.Changed("expires"), credentialNow())
	if err != nil {
		return err
	}

	id := opts.id
	if id == "" {
		if id, err = headercredential.RandomID(); err != nil {
			return err
		}
	} else if !headercredential.ValidID(id) {
		return fmt.Errorf("--id is not a valid credential id (lowercase letters, digits and hyphens, 1 to %d characters, starting and ending with a letter or digit)", headercredential.MaxIDLen)
	}

	// Check the destination before generating, so a refused path costs nothing.
	var out *credentialFile
	if flags.Changed("out") {
		if out, err = openCredentialFile(opts.out); err != nil {
			return err
		}
	}
	cred, err := headercredential.Generate(id)
	if err != nil {
		out.discard()
		return err
	}
	if out != nil {
		if err := out.write(cred.Wire() + "\n"); err != nil {
			return err
		}
	}

	var expires *string
	if !expiry.IsZero() {
		s := expiry.UTC().Format(time.RFC3339Nano)
		expires = &s
	}
	stdout := cmd.OutOrStdout()
	if opts.format == credentialFormatJSON {
		doc := credentialJSON{ID: id, SHA256: cred.DigestHex(), Expires: expires}
		if out != nil {
			doc.File = out.path
		} else {
			doc.Credential = cred.Wire()
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(doc)
	} else {
		err = writeCredentialText(stdout, cmd.ErrOrStderr(), opts.profile, cred, expires, out)
	}
	if err != nil && out != nil {
		return fmt.Errorf("credential written to %s, but output failed: %w", out.path, err)
	}
	return err
}

func writeCredentialText(stdout, stderr io.Writer, profile string, cred headercredential.Credential, expires *string, out *credentialFile) error {
	var b strings.Builder
	if out == nil {
		b.WriteString("Credential (shown once; Sockguard stores only its digest):\n\n")
		fmt.Fprintf(&b, "  %s\n\n", cred.Wire())
	}
	b.WriteString("Config entry (add under clients.header_credential_profiles):\n\n")
	// %q is a valid YAML double-quoted scalar for these values: a profile name
	// is printable text, and an id, digest and RFC 3339 time need no escapes.
	b.WriteString("clients:\n  header_credential_profiles:\n")
	fmt.Fprintf(&b, "    - profile: %q\n      credentials:\n        - id: %q\n          sha256: %q\n", profile, cred.ID, cred.DigestHex())
	if expires != nil {
		fmt.Fprintf(&b, "          expires: %q\n", *expires)
	}
	if out == nil {
		b.WriteString("\nClient side, Docker CLI (~/.docker/config.json):\n\n")
		fmt.Fprintf(&b, "  {\"HttpHeaders\": {%q: %q}}\n", headercredential.HeaderName, cred.Wire())
	}
	if _, err := io.WriteString(stdout, b.String()); err != nil {
		if out != nil {
			return err
		}
		return fmt.Errorf("write output (the credential was not shown; generate a new one): %w", err)
	}
	if out != nil {
		if _, err := fmt.Fprintf(stderr, "credential written to %s (mode 0600); it is not printed here\n", out.path); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}
	return nil
}

func runCredentialHash(cmd *cobra.Command, _ []string) error {
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4096))
	if err != nil {
		return fmt.Errorf("credential hash: read stdin: %w", err)
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	cred, err := headercredential.Parse(line)
	if err != nil {
		return fmt.Errorf("credential hash: stdin is not a credential of the form sgc1_<id>_<64 lowercase hex>: %w", err)
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "id: %s\nsha256: %s\n", cred.ID, cred.DigestHex()); err != nil {
		return fmt.Errorf("credential hash: write output: %w", err)
	}
	return nil
}

func validateCredentialProfile(profile string) error {
	if strings.TrimSpace(profile) == "" || profile != strings.TrimSpace(profile) {
		return errors.New("--profile must name a client profile, without leading or trailing space")
	}
	for _, r := range profile {
		if unicode.IsControl(r) {
			return errors.New("--profile must not contain control characters")
		}
	}
	return nil
}

// resolveCredentialExpiry enforces "exactly one of --valid-for, --expires,
// --no-expiry" and returns the expiry, or the zero time for no expiry.
func resolveCredentialExpiry(opts credentialNewOptions, validForSet, expiresSet bool, now time.Time) (time.Time, error) {
	chosen := 0
	for _, set := range []bool{validForSet, expiresSet, opts.noExpiry} {
		if set {
			chosen++
		}
	}
	if chosen != 1 {
		return time.Time{}, errors.New("choose exactly one of --valid-for, --expires or --no-expiry")
	}
	switch {
	case opts.noExpiry:
		return time.Time{}, nil
	case validForSet:
		d, err := parseCredentialValidFor(opts.validFor)
		if err != nil {
			return time.Time{}, err
		}
		return now.Add(d).UTC(), nil
	default:
		t, err := config.ParseHeaderCredentialExpiry(opts.expires)
		if opts.expires == "" || err != nil {
			return time.Time{}, errors.New("--expires is not an RFC 3339 time with an offset such as 2027-04-15T00:00:00Z")
		}
		if !t.After(now) {
			return time.Time{}, errors.New("--expires is not in the future")
		}
		return t, nil
	}
}

// credentialDaysWeeks matches the day and week forms of --valid-for. It is
// anchored and digits-only, so "1wd", "+5d" and " 5d" are not a lifetime.
var credentialDaysWeeks = regexp.MustCompile(`^([0-9]{1,6})([dw])$`)

// parseCredentialValidFor accepts only lifetimes that are whole seconds.
func parseCredentialValidFor(s string) (time.Duration, error) {
	// The message never includes s: a credential pasted into the wrong flag
	// would otherwise be echoed into the terminal and any captured logs.
	bad := errors.New("--valid-for must be a positive number of days (90d), weeks (12w) or a Go duration of at least one second in whole seconds (720h)")
	if m := credentialDaysWeeks.FindStringSubmatch(s); m != nil {
		n, err := strconv.Atoi(m[1])
		if err != nil || n <= 0 {
			return 0, bad
		}
		unit := 24 * time.Hour
		limit := credentialMaxValidDays
		if m[2] == "w" {
			unit = 7 * 24 * time.Hour
			limit = credentialMaxValidDays / 7
		}
		if n > limit {
			return 0, bad
		}
		return time.Duration(n) * unit, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || strings.HasPrefix(s, "-") {
		return 0, bad
	}
	if strings.Contains(s, ".") {
		d = exactCredentialDuration(s)
	}
	if d < time.Second || d%time.Second != 0 || d > credentialMaxValidDays*24*time.Hour {
		return 0, bad
	}
	return d, nil
}

var credentialDurationPart = regexp.MustCompile(`([0-9.]+)([a-zµμ]+)`)

// time.ParseDuration validates the syntax but rounds individual components
// to nanoseconds. Sum their decimal values exactly before testing the lifetime.
func exactCredentialDuration(s string) time.Duration {
	var nanos big.Rat
	for _, part := range credentialDurationPart.FindAllStringSubmatch(s, -1) {
		number := part[1]
		if !strings.Contains(number, ".") {
			number += "." // Force decimal for integer components with leading zeros.
		}
		value, ok := new(big.Rat).SetString(number)
		unit, err := time.ParseDuration("1" + part[2])
		if !ok || err != nil {
			return 0
		}
		nanos.Add(&nanos, value.Mul(value, new(big.Rat).SetInt64(int64(unit))))
	}
	if !nanos.IsInt() || !nanos.Num().IsInt64() {
		return 0
	}
	return time.Duration(nanos.Num().Int64())
}

// credentialFile is an exclusively created 0600 file that holds the
// credential. It is created before the credential exists, so a refused path
// is reported first, and is removed again if writing fails.
type credentialFile struct {
	path string
	f    *os.File
}

func openCredentialFile(path string) (*credentialFile, error) {
	if looksLikeCredentialPath(path) {
		return nil, errCredentialLookingOutPath
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve --out: %w", err)
	}
	if looksLikeCredentialPath(abs) {
		return nil, errCredentialLookingOutPath
	}
	dir := filepath.Dir(abs)
	info, err := os.Stat(dir)
	switch {
	case err != nil:
		return nil, fmt.Errorf("--out directory %s: %w", dir, err)
	case !info.IsDir():
		return nil, fmt.Errorf("--out directory %s is not a directory", dir)
	case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("--out directory %s has mode %04o, looser than 0700; run chmod 700 on it or use another directory", dir, info.Mode().Perm())
	}
	if err := checkCredentialDirectoryACL(dir); err != nil {
		return nil, fmt.Errorf("check --out directory %s ACL: %w", dir, err)
	}
	f, err := os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, credentialFileMode) // #nosec G304 -- operator-chosen output path, created exclusively in a checked directory.
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("--out %s already exists; refusing to overwrite it", abs)
		}
		return nil, fmt.Errorf("create --out %s: %w", abs, err)
	}
	file := &credentialFile{path: abs, f: f}
	// The create mode is subject to the umask; make it exact.
	if err := f.Chmod(credentialFileMode); err != nil {
		file.discard()
		return nil, fmt.Errorf("chmod --out %s: %w", abs, err)
	}
	if err := checkCredentialACL(f); err != nil {
		file.discard()
		return nil, fmt.Errorf("check --out %s ACL: %w", abs, err)
	}
	return file, nil
}

func (c *credentialFile) write(content string) error {
	if c == nil {
		return nil
	}
	if _, err := io.WriteString(c.f, content); err != nil {
		c.discard()
		return fmt.Errorf("write --out %s: %w", c.path, err)
	}
	if err := c.f.Close(); err != nil {
		_ = os.Remove(c.path)
		return fmt.Errorf("close --out %s: %w", c.path, err)
	}
	return nil
}

// discard closes and removes the file. It is safe on nil.
func (c *credentialFile) discard() {
	if c == nil {
		return
	}
	_ = c.f.Close()
	_ = os.Remove(c.path)
}
