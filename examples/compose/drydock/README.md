# Sockguard + drydock

**Who this is for:** Teams running [drydock](https://github.com/CodesWhat/drydock) for container update management and wanting to eliminate the raw Docker socket mount from the drydock container.

**What's exposed:** Plaintext TCP on port 2375, on the compose network only. Drydock connects to `sockguard:2375` instead of mounting `/var/run/docker.sock`. Port 3000 is the drydock web UI, published on `127.0.0.1` only.

Drydock runs as UID 1000, so it can't open sockguard's owner-only unix socket (UID 65532). That's why this example uses TCP. The listener has no TLS or client authentication, so any container on this network can use it. Don't publish port 2375, and only attach containers you trust.

## Security tradeoffs

| Control | Status |
|---|---|
| sockguard: `read_only`, `cap_drop: ALL`, `no-new-privileges` | Enabled |
| No raw socket in drydock container | Yes: TCP to sockguard |
| sockguard port published to the host | No |
| TLS or client authentication on the listener | No: private compose network only |
| drydock UI authentication | Anonymous, loopback only (`DD_ANONYMOUS_AUTH_CONFIRM=true`). Set up Basic Auth or OIDC before exposing it |
| Exec denied | Yes |
| Build denied | Yes |
| Raw log/archive streams denied | Yes: no `insecure_allow_read_exfiltration` |
| Image pulls | All registries allowed (drydock tracks arbitrary images) |
| Bind mounts on container create | Denied unless you add paths to `allowed_bind_mounts` |

## Usage

Set the Docker socket's group GID so sockguard can open `/var/run/docker.sock` (Linux: `stat -Lc '%g'`; macOS: `stat -Lf '%g'`):

```bash
case "$(uname -s)" in
  Linux) export DOCKER_SOCK_GID="$(stat -Lc '%g' /var/run/docker.sock)" ;;
  Darwin) export DOCKER_SOCK_GID="$(stat -Lf '%g' /var/run/docker.sock)" ;;
  *) echo "Unsupported host OS" >&2; exit 1 ;;
esac
docker compose up -d
# drydock UI: http://localhost:3000
```

To allowlist bind mounts for containers drydock recreates, add host paths to `sockguard.yaml` under `request_body.container_create.allowed_bind_mounts`.
