package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const (
	// approvalIDLen is the length of a full approval id: 16 random bytes in hex.
	approvalIDLen = 32
	// approvalIDMinPrefix is the shortest id prefix the CLI will resolve.
	approvalIDMinPrefix = 8
	// approvalsMaxResponse bounds what the CLI reads back from the admin
	// listener.
	approvalsMaxResponse = 4 << 20
	// approvalsRequestTimeout bounds each call to the admin listener.
	approvalsRequestTimeout = 20 * time.Second
)

// approvalsIsTerminal reports whether r is an interactive terminal, and
// approvalsOutIsTerminal the same for w. They are variables so tests can stand
// in for one.
var (
	approvalsIsTerminal    = func(r io.Reader) bool { return isCharDevice(r) }
	approvalsOutIsTerminal = func(w io.Writer) bool { return isCharDevice(w) }
)

// isCharDevice reports whether v is an open terminal. A character-device mode
// check is not enough: /dev/null is a character device too, and a prompt
// answered from it is not a person at a keyboard.
func isCharDevice(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// stickyWriter remembers the first write error, so a command that has to show
// the operator something before it acts can tell that it did not get shown.
type stickyWriter struct {
	w   io.Writer
	err error
}

func (s *stickyWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

func init() { rootCmd.AddCommand(newApprovalsCommand()) }

// approvalsCLI holds the flags shared by the approvals subcommands.
type approvalsCLI struct {
	socket     string
	address    string
	tlsCert    string
	tlsKey     string
	tlsCA      string
	serverName string
}

func newApprovalsCommand() *cobra.Command {
	c := &approvalsCLI{}
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "List, review and decide requests held for operator approval",
		Long: `Talk to the dedicated admin listener of a running sockguard to decide the
requests that a hold rule is waiting on.

The admin listener comes from --config (admin.listen), or from --socket or
--address. A unix socket identifies you by your uid. A TCP admin listener needs
mutual TLS, so pass --tls-cert and --tls-key (and --tls-ca to trust the
listener's certificate).

approve always fetches the request and prints it in full before it asks you to
confirm, and it sends back the digest of what you were shown, so a request that
changed in between is refused.`,
		Args:         cobra.NoArgs,
		RunE:         printCommandHelp,
		SilenceUsage: true,
	}
	f := cmd.PersistentFlags()
	f.StringVar(&c.socket, "socket", "", "admin listener unix socket (overrides config)")
	f.StringVar(&c.address, "address", "", "admin listener host:port, mutual TLS (overrides config)")
	f.StringVar(&c.tlsCert, "tls-cert", "", "client certificate for a TCP admin listener")
	f.StringVar(&c.tlsKey, "tls-key", "", "client key for a TCP admin listener")
	f.StringVar(&c.tlsCA, "tls-ca", "", "CA bundle that signed the admin listener's certificate (default: system roots)")
	f.StringVar(&c.serverName, "tls-server-name", "", "server name to verify on a TCP admin listener (default: the address host)")

	cmd.AddCommand(c.listCommand(), c.showCommand(), c.approveCommand(), c.denyCommand())
	return cmd
}

func (c *approvalsCLI) listCommand() *cobra.Command {
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:          "list",
		Short:        "List pending approvals",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveOutputFormat(cmd, "json", legacyJSONFormat(asJSON))
			if err != nil {
				return err
			}
			client, err := c.client(cmd)
			if err != nil {
				return err
			}
			state := "pending"
			if all {
				state = "all"
			}
			body, err := client.call(cmd.Context(), http.MethodGet, "/admin/approvals?state="+state, nil)
			if err != nil {
				return err
			}
			if format == outputJSON {
				return writeIndentedJSON(cmd.OutOrStdout(), body)
			}
			var list struct {
				Approvals []approvalView `json:"approvals"`
			}
			if err := json.Unmarshal(body, &list); err != nil {
				return fmt.Errorf("decode the approvals list: %w", err)
			}
			return writeApprovalsTable(cmd.OutOrStdout(), list.Approvals, all, time.Now())
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include decided approvals still held in memory")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the admin API's JSON")
	addOutputFormatFlag(cmd)
	return cmd
}

func (c *approvalsCLI) showCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:          "show <id>",
		Short:        "Print one held request in full",
		Args:         oneApprovalID,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveOutputFormat(cmd, "json", legacyJSONFormat(asJSON))
			if err != nil {
				return err
			}
			client, err := c.client(cmd)
			if err != nil {
				return err
			}
			id, err := client.resolveID(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			body, err := client.call(cmd.Context(), http.MethodGet, "/admin/approvals/"+id, nil)
			if err != nil {
				return err
			}
			if format == outputJSON {
				return writeIndentedJSON(cmd.OutOrStdout(), body)
			}
			detail, err := decodeApprovalDetail(body)
			if err != nil {
				return err
			}
			return writeApprovalDetail(cmd.OutOrStdout(), detail, time.Now())
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the admin API's JSON")
	addOutputFormatFlag(cmd)
	return cmd
}

func oneApprovalID(cmd *cobra.Command, args []string) error {
	if len(args) != 1 {
		return usageErrorf("%s needs one approval ID. Run 'sockguard approvals list' to find it", cmd.CommandPath())
	}
	return nil
}

func (c *approvalsCLI) approveCommand() *cobra.Command {
	var note, outFile string
	var remember, yes bool
	cmd := &cobra.Command{
		Use:   "approve <id>",
		Short: "Approve a held request after reviewing it",
		Long: `Fetch the held request, print it in full and ask for confirmation on the
terminal. The approval carries the digest of the rendering you were shown, so
the server refuses it if the request is not exactly what you reviewed.

The prompt needs a terminal on both stdin and stdout. --yes skips it. The
request is still fetched and printed first, and if it cannot be printed nothing
is approved, with or without --yes.

--remember also prints a rule suggestion in the policy suggest format for you to
review. It changes no policy and sockguard writes no config. The retry that
uses this approval (within approvals.grant_ttl) is forwarded once, and a later
identical request is held again until you edit your config and reload. --out
appends the suggestion to a file on this machine.`,
		Args:         oneApprovalID,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if outFile != "" && !remember {
				return usageErrorf("--out needs --remember")
			}
			client, err := c.client(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			id, err := client.resolveID(ctx, args[0])
			if err != nil {
				return err
			}
			body, err := client.call(ctx, http.MethodGet, "/admin/approvals/"+id, nil)
			if err != nil {
				return err
			}
			detail, err := decodeApprovalDetail(body)
			if err != nil {
				return err
			}
			// Nothing is approved unless the operator was actually shown the
			// request, so a rendering that could not be written stops here, with
			// or without --yes.
			out := cmd.OutOrStdout()
			if err := writeApprovalDetail(out, detail, time.Now()); err != nil {
				return fmt.Errorf("could not show the request, so nothing was approved: %w", err)
			}
			if detail.State != "pending" {
				return fmt.Errorf("approval %s is %s, not pending", shortID(id), termSafe(detail.State, false))
			}
			// The digest sent back is of the text that was just printed, not
			// the one the server claims, so a rendering that does not hash to
			// its digest is never approved.
			seen := renderDigest(detail.Render)
			if !strings.EqualFold(seen, detail.RenderSHA256) {
				return errors.New("the rendering shown does not match the digest the admin listener reported, so nothing was approved")
			}
			if !yes {
				// The prompt only means something when a person reads the
				// rendering on a terminal and answers at the keyboard. Piped
				// output can be swallowed, and piped input can answer for them.
				if !approvalsIsTerminal(cmd.InOrStdin()) || !approvalsOutIsTerminal(cmd.OutOrStdout()) {
					return errors.New("approve needs a terminal on both stdin and stdout to confirm. Review the request above and pass --yes to approve without a prompt")
				}
				ok, err := confirm(cmd.InOrStdin(), out, "Approve this request? [y/N] ")
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("not approved")
				}
			}
			payload, err := json.Marshal(map[string]any{
				"decision": "approve", "seen": seen, "note": note, "remember": remember,
			})
			if err != nil {
				return err
			}
			resp, err := client.call(ctx, http.MethodPost, "/admin/approvals/"+id, payload)
			if err != nil {
				return err
			}
			var decided struct {
				approvalView
				Suggestion *struct {
					Snippet string `json:"snippet"`
					Reason  string `json:"reason"`
				} `json:"suggestion"`
			}
			if err := json.Unmarshal(resp, &decided); err != nil {
				return fmt.Errorf("decode the decision: %w", err)
			}
			fmt.Fprintf(out, "approved %s. If the client got approval_pending, it has to retry the same request before %s.\n",
				shortID(decided.ID), decided.Expires.Local().Format(time.RFC3339))
			if !remember {
				return nil
			}
			if decided.Suggestion == nil || decided.Suggestion.Snippet == "" {
				reason := "no safe suggestion"
				if decided.Suggestion != nil && decided.Suggestion.Reason != "" {
					reason = decided.Suggestion.Reason
				}
				fmt.Fprintf(out, "%s. The approval stands.\n", termSafe(strings.TrimRight(reason, "."), false))
				if outFile != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "nothing appended to %s\n", outFile)
					return fmt.Errorf("the request is approved, but there was no safe suggestion to append to %s", outFile)
				}
				return nil
			}
			snippet := decided.Suggestion.Snippet
			sw := &stickyWriter{w: out}
			fmt.Fprintf(sw, "\n%s", termSafe(snippet, true))
			if !strings.HasSuffix(snippet, "\n") {
				fmt.Fprintln(sw)
			}
			if outFile != "" {
				if err := appendSnippet(outFile, snippet); err != nil {
					return fmt.Errorf("the request is approved, but the suggestion was not saved to %s: %w", outFile, err)
				}
				fmt.Fprintf(sw, "suggestion appended to %s\n", outFile)
			}
			if sw.err != nil {
				return fmt.Errorf("the request is approved, but the suggestion could not be written: %w", sw.err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&note, "note", "", "a note recorded with the decision (up to 256 bytes)")
	cmd.Flags().BoolVar(&remember, "remember", false, "also print a rule suggestion for this request (changes no policy; the approval is still one-use)")
	cmd.Flags().StringVar(&outFile, "out", "", "append the rule suggestion to this local file (needs --remember)")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

// appendSnippet appends one suggestion to a file on the operator's machine,
// creating it private when it does not exist. A file that already has content
// gets a newline first if its last line is unterminated, then a blank line, so
// suggestions never run together.
func appendSnippet(file, snippet string) error {
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- operator-chosen local output file from --out.
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	var prefix string
	if info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, info.Size()-1); err != nil {
			_ = f.Close()
			return err
		}
		if last[0] != '\n' {
			prefix = "\n"
		}
		prefix += "\n"
	}
	if !strings.HasSuffix(snippet, "\n") {
		snippet += "\n"
	}
	if _, err := f.WriteString(prefix + snippet); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (c *approvalsCLI) denyCommand() *cobra.Command {
	var note string
	cmd := &cobra.Command{
		Use:          "deny <id>",
		Short:        "Deny a held request",
		Args:         oneApprovalID,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := c.client(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			id, err := client.resolveID(ctx, args[0])
			if err != nil {
				return err
			}
			payload, err := json.Marshal(map[string]any{"decision": "deny", "note": note})
			if err != nil {
				return err
			}
			resp, err := client.call(ctx, http.MethodPost, "/admin/approvals/"+id, payload)
			if err != nil {
				return err
			}
			var decided approvalView
			if err := json.Unmarshal(resp, &decided); err != nil {
				return fmt.Errorf("decode the decision: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "denied %s\n", shortID(decided.ID))
			return nil
		},
	}
	cmd.Flags().StringVar(&note, "note", "", "a note recorded with the decision (up to 256 bytes)")
	return cmd
}

// approvalView is the CLI's copy of the admin API's entry.
type approvalView struct {
	ID        string     `json:"id"`
	State     string     `json:"state"`
	Profile   string     `json:"profile"`
	Listener  string     `json:"listener"`
	Principal string     `json:"principal"`
	Method    string     `json:"method"`
	Path      string     `json:"path"`
	Rule      int        `json:"rule"`
	OverLimit bool       `json:"over_limit,omitempty"`
	Flags     []string   `json:"risk_flags"`
	Created   time.Time  `json:"created"`
	Expires   time.Time  `json:"expires"`
	Decided   *time.Time `json:"decided"`
	Approver  string     `json:"approver"`
	Note      string     `json:"note"`
}

type approvalDetailView struct {
	approvalView
	Render       string `json:"render"`
	RenderSHA256 string `json:"render_sha256"`
}

func decodeApprovalDetail(body []byte) (approvalDetailView, error) {
	var d approvalDetailView
	if err := json.Unmarshal(body, &d); err != nil {
		return d, fmt.Errorf("decode the approval: %w", err)
	}
	if d.RenderSHA256 == "" || d.Render == "" {
		return d, errors.New("the admin listener returned no rendering to review")
	}
	return d, nil
}

// renderDigest is the lowercase hex SHA-256 of a rendering, the form the
// registry stores and compares.
func renderDigest(render string) string {
	sum := sha256.Sum256([]byte(render))
	return hex.EncodeToString(sum[:])
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func writeApprovalsTable(w io.Writer, list []approvalView, all bool, now time.Time) error {
	if len(list) == 0 {
		if all {
			_, err := fmt.Fprintln(w, "no approvals")
			return err
		}
		_, err := fmt.Fprintln(w, "no pending approvals")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tSTATE\tPROFILE\tREQUEST\tFLAGS\tEXPIRES"); err != nil {
		return err
	}
	for _, a := range list {
		flags := "-"
		if len(a.Flags) > 0 {
			flags = termSafe(strings.Join(a.Flags, ","), false)
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s %s\t%s\t%s\n",
			shortID(termSafe(a.ID, false)), termSafe(a.State, false), termSafe(a.Profile, false),
			termSafe(a.Method, false), termSafe(a.Path, false), flags, pendingApprovalExpiry(a.State, a.Expires, now)); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func writeApprovalDetail(output io.Writer, d approvalDetailView, now time.Time) error {
	w := &stickyWriter{w: output}
	fmt.Fprintf(w, "approval %s  %s  profile %s\n", termSafe(d.ID, false), termSafe(d.State, false), termSafe(d.Profile, false))
	fmt.Fprintf(w, "expires  %s\n", pendingApprovalExpiry(d.State, d.Expires, now))
	if d.Approver != "" {
		fmt.Fprintf(w, "decided by %s\n", termSafe(d.Approver, false))
	}
	if d.Note != "" {
		fmt.Fprintf(w, "note     %s\n", termSafe(d.Note, false))
	}
	fmt.Fprintf(w, "digest   %s\n\n", termSafe(d.RenderSHA256, false))
	text := termSafe(d.Render, true)
	fmt.Fprint(w, text)
	if !strings.HasSuffix(text, "\n") {
		fmt.Fprintln(w)
	}
	return w.err
}

func pendingApprovalExpiry(state string, expires, now time.Time) string {
	if state != "pending" {
		return "-"
	}
	return relativeTime(expires, now)
}

func relativeTime(t, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := t.Sub(now).Round(time.Second)
	if d <= 0 {
		return "expired"
	}
	return "in " + d.String()
}

func confirm(in io.Reader, out io.Writer, prompt string) (bool, error) {
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return false, fmt.Errorf("show the confirmation prompt: %w", err)
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return false, fmt.Errorf("read the confirmation: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// termSafe escapes everything that is not printable ASCII before text from the
// server reaches a terminal, so a request can't move the cursor, recolour the
// screen or hide text. Newlines survive in multi-line text only.
func termSafe(s string, multiline bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n' && multiline:
			b.WriteByte('\n')
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		i += size
	}
	return b.String()
}

func writeIndentedJSON(w io.Writer, body []byte) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, body, "", "  "); err != nil {
		return fmt.Errorf("the admin listener returned invalid JSON: %w", err)
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

// approvalsClient talks to the admin listener.
type approvalsClient struct {
	http    *http.Client
	baseURL string
	display string
}

// client resolves where the admin listener is and builds a client for it.
func (c *approvalsCLI) client(cmd *cobra.Command) (*approvalsClient, error) {
	network, address, display := "", "", ""
	var tlsCfg *tls.Config
	switch {
	case c.socket != "":
		network, address, display = "unix", c.socket, "unix://"+c.socket
	case c.address != "":
		network, address, display = "tcp", c.address, "tcp://"+c.address
	default:
		if err := requireExplicitConfigFile(cmd, cfgFile); err != nil {
			return nil, fmt.Errorf("config preflight: %w", err)
		}
		cfg, err := newServeDeps().loadConfig(cfgFile)
		if err != nil {
			return nil, fmt.Errorf("config load: %w", err)
		}
		network, address, display, err = adminEndpointFromConfig(cfg)
		if err != nil {
			return nil, err
		}
	}
	if network == "tcp" {
		var err error
		tlsCfg, err = c.clientTLS(address)
		if err != nil {
			return nil, err
		}
	}

	scheme := "http"
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		DisableKeepAlives: true,
	}
	if tlsCfg != nil {
		scheme = "https"
		transport.TLSClientConfig = tlsCfg
	}
	return &approvalsClient{
		http:    &http.Client{Transport: transport, Timeout: approvalsRequestTimeout},
		baseURL: scheme + "://sockguard",
		display: display,
	}, nil
}

// adminEndpointFromConfig finds the dedicated admin listener in the config.
func adminEndpointFromConfig(cfg *config.Config) (network, address, display string, err error) {
	switch {
	case !cfg.Admin.Enabled || !cfg.Admin.Listen.Configured():
		return "", "", "", errors.New("the config has no dedicated admin listener (admin.enabled and admin.listen). Set one, or pass --socket or --address")
	case cfg.Admin.Listen.Socket != "":
		return "unix", cfg.Admin.Listen.Socket, "unix://" + cfg.Admin.Listen.Socket, nil
	default:
		return "tcp", cfg.Admin.Listen.Address, "tcp://" + cfg.Admin.Listen.Address, nil
	}
}

// clientTLS builds the mutual TLS config for a TCP admin listener. The
// listener requires a verified client certificate, so one is mandatory.
func (c *approvalsCLI) clientTLS(address string) (*tls.Config, error) {
	if c.tlsCert == "" || c.tlsKey == "" {
		return nil, errors.New("a TCP admin listener requires mutual TLS: pass --tls-cert and --tls-key")
	}
	pair, err := tls.LoadX509KeyPair(c.tlsCert, c.tlsKey)
	if err != nil {
		return nil, fmt.Errorf("load the client certificate: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ServerName:   c.serverName,
	}
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("admin address %q: %w", address, err)
		}
		cfg.ServerName = host
	}
	if c.tlsCA != "" {
		pem, err := os.ReadFile(c.tlsCA)
		if err != nil {
			return nil, fmt.Errorf("read --tls-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--tls-ca %s holds no certificate", c.tlsCA)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// The HTTP host is a placeholder. The dialer connects to the listener instead.
func listenerRequestError(err error) error {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		return requestErr.Err
	}
	return err
}

// call sends one request and returns the body of a 2xx answer. Anything else
// becomes an error that carries the server's message.
func (c *approvalsClient) call(ctx context.Context, method, target string, body []byte) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+target, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach the admin listener at %s: %w", c.display, listenerRequestError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, approvalsMaxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read the admin listener's answer: %w", err)
	}
	if len(data) > approvalsMaxResponse {
		return nil, errors.New("the admin listener's answer is too large")
	}
	if resp.StatusCode/100 != 2 {
		return nil, approvalsHTTPError(resp.StatusCode, data)
	}
	return data, nil
}

func approvalsHTTPError(status int, body []byte) error {
	var msg struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &msg)
	text := termSafe(msg.Message, false)
	if text == "" {
		text = http.StatusText(status)
	}
	switch status {
	case http.StatusConflict:
		return fmt.Errorf("%s (HTTP 409)", text)
	case http.StatusUnprocessableEntity:
		return fmt.Errorf("%s (HTTP 422). Review the request again with 'sockguard approvals show' and retry", text)
	}
	return fmt.Errorf("the admin listener answered HTTP %d: %s", status, text)
}

// resolveID turns an id or a unique prefix of at least eight characters into
// a full id.
func (c *approvalsClient) resolveID(ctx context.Context, arg string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(arg))
	if len(id) < approvalIDMinPrefix {
		return "", fmt.Errorf("approval id %q is too short: give at least %d characters", termSafe(arg, false), approvalIDMinPrefix)
	}
	if len(id) > approvalIDLen || strings.Trim(id, "0123456789abcdef") != "" {
		return "", fmt.Errorf("%q is not an approval id", termSafe(arg, false))
	}
	if len(id) == approvalIDLen {
		return id, nil
	}
	body, err := c.call(ctx, http.MethodGet, "/admin/approvals?state="+url.QueryEscape("all"), nil)
	if err != nil {
		return "", err
	}
	var list struct {
		Approvals []approvalView `json:"approvals"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return "", fmt.Errorf("decode the approvals list: %w", err)
	}
	var matches []string
	for _, a := range list.Approvals {
		if strings.HasPrefix(a.ID, id) {
			matches = append(matches, a.ID)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no approval starts with %s", id)
	case 1:
		return matches[0], nil
	}
	return "", fmt.Errorf("%s matches %d approvals: give more of the id", id, len(matches))
}
