package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const (
	healthcheckDefaultTimeout = 3 * time.Second
	healthcheckMaxBody        = 4 << 10
	healthcheckMaxCmdline     = 64 << 10
	healthcheckMaxMessage     = 300
)

// healthcheckSettings are what the command needs from the running proxy's
// configuration.
type healthcheckSettings struct {
	cfg          *config.Config
	probeAddress string
	// fromServe is true when they were read the way the running serve read
	// them. Otherwise the address is a guess.
	fromServe bool
	// configChanged is true when the file those settings came from changed
	// after serve started, so it may not describe the running proxy.
	configChanged bool
}

// healthcheckTarget is the endpoint the command dials.
type healthcheckTarget struct {
	network string
	address string
	// path is the health path to GET. Empty means a successful connect is all
	// that can be asked for.
	path string
}

func init() {
	rootCmd.AddCommand(newHealthcheckCmd(healthcheckProcRoot()))
}

// healthcheckProcRoot is where PID 1 is described, on platforms that do so.
func healthcheckProcRoot() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return "/proc"
}

func newHealthcheckCmd(procRoot string) *cobra.Command {
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Check that the running proxy answers (container HEALTHCHECK)",
		Long: `Exit 0 when the running proxy answers and 1 when it doesn't.

Without --config, --listen-socket or --health-probe-address the settings come
from the serve process running as PID 1 (Linux), then from the environment, the
default config file and the built-in defaults. In that mode the check exits 0
when it can't tell: a config that can't be read, a unix socket it isn't allowed
to open, an address guessed without serve's arguments that won't connect, or
anything but a 503 or a timeout once the config file has changed since serve
started.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	fail := func(cmd *cobra.Command, err error) error {
		fmt.Fprintln(cmd.ErrOrStderr(), healthcheckLine("unhealthy: "+err.Error()))
		return err
	}
	usageFail := func(cmd *cobra.Command, err error) error {
		err = fail(cmd, err)
		printHelpHint(cmd)
		return err
	}
	cmd.Args = func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return usageFail(cmd, err)
		}
		return nil
	}
	cmd.SetFlagErrorFunc(usageFail)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if timeout <= 0 {
			return usageFail(cmd, errors.New("--timeout must be positive"))
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		var settings healthcheckSettings
		var err error
		explicit := healthcheckExplicit(cmd)
		if explicit {
			settings, err = explicitHealthcheckSettings(cmd)
			if err != nil {
				return fail(cmd, err)
			}
		} else {
			settings, err = containerHealthcheckSettings(cmd, procRoot)
			if err != nil {
				// Not knowing where to look is not a failed probe. serve refuses
				// to start on a bad config and hot reload keeps the old one, so
				// the running proxy is fine, and a false "unhealthy" would get
				// the container killed.
				fmt.Fprintln(cmd.OutOrStdout(), healthcheckLine("not checked: "+err.Error()))
				return nil
			}
		}

		target := settings.target()
		message, err := probeHealth(ctx, target)
		if err != nil {
			if reason := healthcheckUnknown(err, target, settings); !explicit && reason != "" {
				fmt.Fprintln(cmd.OutOrStdout(), healthcheckLine("not checked: "+reason+": "+err.Error()))
				return nil
			}
			return fail(cmd, err)
		}
		fmt.Fprintln(cmd.OutOrStdout(), healthcheckLine("healthy: "+message))
		return nil
	}
	cmd.Flags().String("listen-socket", "", "proxy socket path (overrides config)")
	cmd.Flags().String("health-probe-address", "", "check the HTTP health probe listener on this address")
	cmd.Flags().DurationVar(&timeout, "timeout", healthcheckDefaultTimeout, "total time allowed for the check")
	return cmd
}

// healthcheckUnknown says why a failed probe in container mode tells nothing
// about the proxy, or "" when it does.
func healthcheckUnknown(err error, target healthcheckTarget, settings healthcheckSettings) string {
	var dialErr *healthDialError
	dialFailed := errors.As(err, &dialErr)
	if dialFailed && target.network == "unix" && errors.Is(err, fs.ErrPermission) {
		// The socket is there; this process just can't open it, as when root
		// runs without CAP_DAC_OVERRIDE and socket_uid names another user.
		return "no permission to open the socket"
	}
	if settings.configChanged {
		// The target may not be the running proxy's. A 503 still comes from a
		// health handler, and a connection that hangs is a hung proxy.
		var statusErr *healthStatusError
		if errors.As(err, &statusErr) && statusErr.code == http.StatusServiceUnavailable {
			return ""
		}
		if !dialFailed && errors.Is(err, errHealthTimeout) {
			return ""
		}
		return "the config file changed after sockguard started"
	}
	// Otherwise only a failure to connect to a guessed address can say nothing:
	// anything that was reached is judged by its answer.
	if dialFailed && !settings.fromServe {
		return "serve's arguments couldn't be read"
	}
	return ""
}

// healthcheckLine flattens and bounds a message; container engines keep the
// output of every check.
func healthcheckLine(message string) string {
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > healthcheckMaxMessage {
		message = message[:healthcheckMaxMessage] + "..."
	}
	return message
}

func healthcheckExplicit(cmd *cobra.Command) bool {
	if flag := cmd.Flag("config"); flag != nil && flag.Changed {
		return true
	}
	return cmd.Flags().Changed("listen-socket") || cmd.Flags().Changed("health-probe-address")
}

func healthcheckConfigPath(cmd *cobra.Command) string {
	if flag := cmd.Flag("config"); flag != nil {
		return flag.Value.String()
	}
	return ""
}

// loadHealthcheckConfig reads the config for its addresses only. A signed
// policy bundle's file is read the same way and not verified: nothing here
// enforces policy, and serve has already verified what it is running.
func loadHealthcheckConfig(cmd *cobra.Command, path string, required bool) (healthcheckSettings, error) {
	load := config.LoadWithData
	if required {
		load = config.LoadWithDataRequired
	}
	cfg, _, err := load(path)
	if err != nil {
		return healthcheckSettings{}, fmt.Errorf("config load: %w", err)
	}
	if err := applyFlagOverrides(cmd, cfg); err != nil {
		return healthcheckSettings{}, fmt.Errorf("apply flag overrides: %w", err)
	}
	settings := healthcheckSettings{cfg: cfg}
	if err := applyStringFlagOverride(cmd, "health-probe-address", func(v string) { settings.probeAddress = v }); err != nil {
		return healthcheckSettings{}, err
	}
	return settings, nil
}

func explicitHealthcheckSettings(cmd *cobra.Command) (healthcheckSettings, error) {
	path := healthcheckConfigPath(cmd)
	if err := requireExplicitConfigFile(cmd, path); err != nil {
		return healthcheckSettings{}, fmt.Errorf("config preflight: %w", err)
	}
	settings, err := loadHealthcheckConfig(cmd, path, false)
	if err == nil && cmd.Flags().Changed("listen-socket") {
		// The named socket is the one to check, whatever the file lists.
		settings.cfg.Listeners = nil
	}
	return settings, err
}

// containerHealthcheckSettings reads the settings the way the running serve
// process did. A HEALTHCHECK is a separate process: it has the container's
// environment but not serve's flags, so those come from PID 1.
func containerHealthcheckSettings(cmd *cobra.Command, procRoot string) (healthcheckSettings, error) {
	var args []string
	var found bool
	if procRoot != "" {
		args, found = sockguardArgs(filepath.Join(procRoot, "1", "cmdline"))
	}
	if found {
		serve, isServe, err := parseServeArgs(args, healthcheckConfigPath(cmd))
		if err != nil {
			return healthcheckSettings{}, fmt.Errorf("serve arguments: %w", err)
		}
		if isServe {
			path := healthcheckConfigPath(serve)
			settings, err := loadHealthcheckConfig(serve, path, serve.Flag("config").Changed)
			settings.fromServe = true
			// After the load, so a save during it counts.
			settings.configChanged = configChangedSinceStart(procRoot, path)
			return settings, err
		}
	}
	return loadHealthcheckConfig(cmd, healthcheckConfigPath(cmd), false)
}

// sockguardArgs returns the arguments that follow sockguard in a NUL separated
// command line. PID 1 may be docker-init or catatonit with sockguard behind it.
func sockguardArgs(cmdlinePath string) ([]string, bool) {
	if cmdlinePath == "" {
		return nil, false
	}
	file, err := os.Open(cmdlinePath) // #nosec G304 -- /proc/1/cmdline, or a test fixture.
	if err != nil {
		return nil, false
	}
	defer func() { _ = file.Close() }()
	// A truncated command line would be parsed as different arguments.
	data, err := io.ReadAll(io.LimitReader(file, healthcheckMaxCmdline+1))
	if err != nil || len(data) > healthcheckMaxCmdline {
		return nil, false
	}
	argv := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
	for i, arg := range argv {
		if filepath.Base(arg) == "sockguard" {
			return argv[i+1:], true
		}
	}
	return nil, false
}

// parseServeArgs parses args with serve's flags on a fresh command, leaving the
// global serveCmd alone. isServe is false when args name another subcommand.
func parseServeArgs(args []string, defaultConfig string) (cmd *cobra.Command, isServe bool, err error) {
	newCommand := func() *cobra.Command {
		c := &cobra.Command{Use: "serve"}
		registerRootFlags(c, new(string), defaultConfig)
		registerServeFlags(c)
		return c
	}

	// Find the subcommand first, ignoring flags only other subcommands have.
	lenient := newCommand()
	lenient.FParseErrWhitelist.UnknownFlags = true
	if err := lenient.ParseFlags(args); err != nil {
		return nil, false, err
	}
	// No subcommand runs serve.
	if positional := lenient.Flags().Args(); len(positional) > 0 && positional[0] != "serve" {
		return nil, false, nil
	}

	cmd = newCommand()
	if err := cmd.ParseFlags(args); err != nil {
		return nil, false, err
	}
	return cmd, true, nil
}

// target picks the endpoint to check: the health probe listener, else a unix
// socket, else plain TCP, else mutual TLS.
func (s healthcheckSettings) target() healthcheckTarget {
	path := ""
	if s.cfg.Health.Enabled {
		path = s.cfg.Health.Path
	}
	if s.probeAddress != "" {
		return healthcheckTarget{network: "tcp", address: healthcheckDialAddress(s.probeAddress), path: path}
	}
	listeners := s.cfg.EffectiveListeners()
	for _, l := range listeners {
		if l.Socket != "" {
			return healthcheckTarget{network: "unix", address: l.Socket, path: path}
		}
	}
	for _, l := range listeners {
		if !l.TLS.Enabled() {
			return healthcheckTarget{network: "tcp", address: healthcheckDialAddress(l.Address), path: path}
		}
	}
	// Mutual TLS only. The command has no client certificate, so it can only
	// connect.
	return healthcheckTarget{network: "tcp", address: healthcheckDialAddress(listeners[0].Address)}
}

// healthcheckDialAddress turns a wildcard bind host into loopback of the same
// family.
func healthcheckDialAddress(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	ip := net.ParseIP(host)
	switch {
	case host == "" || (ip != nil && ip.IsUnspecified() && ip.To4() != nil):
		host = "127.0.0.1"
	case ip != nil && ip.IsUnspecified():
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

var errHealthTimeout = errors.New("timed out")

// healthStatusError is an answer that isn't a healthy one.
type healthStatusError struct {
	code   int
	answer string
}

func (e *healthStatusError) Error() string { return e.answer }

// healthDialError marks a probe that never connected.
type healthDialError struct{ err error }

func (e *healthDialError) Error() string { return e.err.Error() }
func (e *healthDialError) Unwrap() error { return e.err }

// probeHealth returns a short description of a healthy answer, or why the
// target is unhealthy. Neither ever contains the response body.
func probeHealth(ctx context.Context, target healthcheckTarget) (string, error) {
	name := target.network + "://" + target.address
	// Connect first, so a failure to connect is told apart from a bad answer.
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, target.network, target.address)
	if err != nil {
		return "", &healthDialError{probeError(ctx, name, err)}
	}
	defer func() { _ = conn.Close() }()

	if target.path == "" {
		return name + " accepted a connection", nil
	}

	host := target.address
	if target.network == "unix" {
		host = "localhost"
	}
	endpoint := url.URL{Scheme: "http", Host: host, Path: target.path}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", fmt.Errorf("%s: invalid health request", name)
	}
	client := healthcheckClient(func(context.Context) (net.Conn, error) { return conn, nil })
	resp, err := client.Do(req)
	if err != nil {
		return "", probeError(ctx, name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, bodyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, healthcheckMaxBody))

	answer := fmt.Sprintf("%s %s returned %d", name, target.path, resp.StatusCode)
	switch resp.StatusCode {
	case http.StatusOK:
		return answer, nil
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		// The client ACL, a required header credential and the credential
		// failure throttle all answer before the health handler, so the
		// listener is up. The rate limiter sits behind the health handler.
		return answer, nil
	default:
		// A body that stalls is a hung proxy, whatever status it opened with.
		if bodyErr != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", probeError(ctx, name, bodyErr)
		}
		return "", &healthStatusError{code: resp.StatusCode, answer: answer}
	}
}

// healthcheckClient talks to the one endpoint dial reaches. It takes no proxy
// from the environment and follows no redirect.
func healthcheckClient(dial func(context.Context) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx)
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 8 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// probeError names why a probe got no answer. A transport error other than a
// network one can quote bytes the server sent, so it is not repeated.
func probeError(ctx context.Context, name string, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", name, errHealthTimeout)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return fmt.Errorf("%s: %w", name, opErr)
	}
	return fmt.Errorf("%s: no valid HTTP response", name)
}
