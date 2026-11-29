package filter

import (
	"encoding/json"
	"strings"
)

type createLaunchPolicy struct {
	commands    execPolicy
	entrypoints execPolicy
}

func newCreateLaunchPolicy(commands, entrypoints [][]string, allowed, denied, values []string) createLaunchPolicy {
	return createLaunchPolicy{
		commands:    newExecPolicy(ExecOptions{AllowedCommands: commands, AllowedEnvVars: allowed, DeniedEnvVars: denied, AllowedEnvValues: values}),
		entrypoints: newExecPolicy(ExecOptions{AllowedCommands: entrypoints}),
	}
}

func (p createLaunchPolicy) denyReason(command, entrypoint, env []string, subject string) string {
	for _, field := range []struct {
		name   string
		policy execPolicy
		argv   []string
	}{{"command", p.commands, command}, {"entrypoint", p.entrypoints, entrypoint}} {
		if len(field.policy.allowedCommands) == 0 {
			continue
		}
		matched := false
		for _, allowed := range field.policy.allowedCommands {
			if allowed.matches(field.argv) {
				matched = true
				break
			}
		}
		if !matched {
			return subject + " denied: " + field.name + " must be explicitly allowlisted"
		}
	}
	if reason := p.commands.envDenyReason(env); reason != "" {
		return strings.Replace(reason, "exec denied:", subject+" denied:", 1)
	}
	return ""
}

// commandRestricted reports whether the profile pins what a workload may run,
// which is the condition under which a caller-defined health-check command has
// to be held to the same policy as the primary process.
func (p createLaunchPolicy) commandRestricted() bool {
	return len(p.commands.allowedCommands) > 0 || len(p.entrypoints.allowedCommands) > 0
}

// healthcheckDenyReason holds a caller-supplied health-check test to the
// command policy. A health check is a second process the daemon starts inside
// the workload on a timer, so a profile that pins command and entrypoint must
// pin it too. Only three shapes pass: an absent or empty test (the image's own
// check, if any), the exact one-element "NONE" that disables the check, and
// the exec form "CMD" whose argv matches an allowed_commands entry. The shell
// form "CMD-SHELL" and any other first element are refused, because the string
// is interpreted by a shell the policy cannot model and an unknown prefix is
// run as the command by some engines.
func (p createLaunchPolicy) healthcheckDenyReason(test []string, subject, field string) string {
	if !p.commandRestricted() || len(test) == 0 {
		return ""
	}
	if len(test) == 1 && test[0] == "NONE" {
		return ""
	}
	if test[0] == "CMD" {
		for _, allowed := range p.commands.allowedCommands {
			if allowed.matches(test[1:]) {
				return ""
			}
		}
	}
	return subject + " denied: " + field + " command must be explicitly allowlisted in allowed_commands (exec form only)"
}

func (p createLaunchPolicy) envRestricted() bool {
	return len(p.commands.allowedEnvVars) > 0 || len(p.commands.deniedEnvVars) > 0 || len(p.commands.allowedEnvValues) > 0
}

func (p createLaunchPolicy) denyLibpodReason(req libpodContainerCreateRequest) string {
	var secrets map[string]string
	secretErr := error(nil)
	if p.envRestricted() && len(req.EnvSecrets) > 0 {
		secretErr = json.Unmarshal(req.EnvSecrets, &secrets)
	}
	if p.envRestricted() && (req.EnvHost || (req.HTTPProxy != nil && *req.HTTPProxy) || secretErr != nil || len(secrets) > 0 || len(req.EnvMerge) > 0) {
		return "libpod container create denied: environment policy forbids env_host, httpproxy, secret_env and envmerge"
	}
	env := make([]string, 0, len(req.Env))
	for name, value := range req.Env {
		env = append(env, name+"="+value)
	}
	if reason := p.denyReason(req.Command, req.Entrypoint, env, "libpod container create"); reason != "" {
		return reason
	}
	if req.HealthConfig != nil {
		if reason := p.healthcheckDenyReason(req.HealthConfig.Test, "libpod container create", "healthconfig"); reason != "" {
			return reason
		}
	}
	if req.StartupHealthConfig != nil {
		if reason := p.healthcheckDenyReason(req.StartupHealthConfig.Test, "libpod container create", "startupHealthConfig"); reason != "" {
			return reason
		}
	}
	return ""
}
