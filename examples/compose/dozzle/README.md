# Sockguard + Dozzle

**Who this is for:** Teams running [Dozzle](https://dozzle.dev) for its default read-only view (container list, live logs, stats, events) and wanting to eliminate the raw Docker socket mount.

**What's exposed:** Sockguard listens on plaintext TCP `:2375` on the private Docker compose network. Dozzle connects via `DOCKER_HOST=tcp://sockguard:2375`. The port is **not** published to the host. The Dozzle UI is published on `127.0.0.1:8080` only, since Dozzle has no authentication by default. Put it behind Dozzle's auth or a reverse proxy with auth before exposing it beyond the host.

## Why TCP instead of unix socket

Dozzle reads its Docker endpoint from `DOCKER_HOST`, and the proxy has to be reachable over TCP on the compose-internal network.

## Security tradeoffs

| Control | Status |
|---|---|
| sockguard: `read_only`, `cap_drop: ALL`, `no-new-privileges` | Enabled |
| No raw socket in Dozzle container | Yes, TCP to sockguard only |
| Port 2375 exposed to host | No, compose-internal network only |
| Container list, inspect, stats, events | Allowed |
| Ping, version, info | Allowed |
| Container logs | Allowed, `insecure_allow_read_exfiltration: true` required for the log view |
| Start, stop, restart, remove (`DOZZLE_ENABLE_ACTIONS`) | Denied |
| Exec and attach (`DOZZLE_ENABLE_SHELL`) | Denied |
| Create, image, network, volume writes, disk usage, Swarm reads | Denied |

## Not supported

Container actions and the shell (`DOZZLE_ENABLE_ACTIONS`, `DOZZLE_ENABLE_SHELL`) are not supported by this preset. Sockguard refuses the calls they make, so turning them on gives you buttons that fail. Swarm mode and agent mode are untested.

## Enabling container actions

To get Dozzle's start, stop and restart buttons, point the sockguard service at `app/configs/dozzle-with-actions.yaml` (or copy it over `sockguard.yaml`) and set `DOZZLE_ENABLE_ACTIONS=true` on the Dozzle service. The preset adds `POST /containers/*/start`, `stop` and `restart` and nothing else.

- Container remove, kill, create and exec stay denied. Dozzle's server route accepts a `remove` action, but its UI never offers one.
- `DOZZLE_ENABLE_ACTIONS` also switches on Dozzle's image update, host prune and self-update buttons. They need image pulls, container create and prune, so they fail with a refusal.
- Anyone who can open the UI can restart every container Dozzle lists. Set `DOZZLE_AUTH_PROVIDER`.

## Enabling the shell

To get Dozzle's Shell tab, point the sockguard service at `app/configs/dozzle-with-shell.yaml` and set `DOZZLE_ENABLE_SHELL=true` on the Dozzle service. The preset allows exec create, start and resize, and pins `request_body.exec.allowed_commands` to the one command Dozzle v11.5.0 sends for every shell: `sh -c "command -v bash >/dev/null 2>&1 && exec bash || exec sh"`. Any other exec command is refused.

- The pin limits what starts, not what is typed afterwards. Anyone who can open the Shell tab has a shell in every container Dozzle lists, so set `DOZZLE_AUTH_PROVIDER` and limit who holds the shell role.
- `allow_root_user` is on because Dozzle sets no exec User and sockguard treats an empty User as root; `allowed_users: [""]` then refuses any explicit User, so the shell runs as the container's configured user. On exec start Docker reports that user for an unset User, and sockguard accepts it as "unset", so the shell works on images that set `USER`. Containers labeled `com.sockguard.exec=deny` (the official sockguard image carries it) are always refused.
- The Attach tab stays denied. It feeds stdin to the container's main process and the exec allowlist does not cover it.
- The actions and shell variants are separate. To run both, merge the exec rules and `request_body.exec` block of the shell preset into the actions preset by hand.

## Behavior notes

- Network topology redaction is off, because Dozzle parses container network addresses while listing and exits on the redaction placeholder. Mount paths stay redacted (the sockguard default), so Dozzle's container details show placeholders for host paths. Container env is redacted too, and Dozzle doesn't read it.
- Dozzle's volume and disk-size readings come from `GET /system/df`, which this preset denies. Dozzle logs the failure and carries on without those figures.
- Derived from Dozzle v11.5.0 (`internal/container/docker/client.go`). Check the preset against the Dozzle source again when you bump the pinned image.

## Usage

Set the Docker socket's group GID so sockguard can open `/var/run/docker.sock` (Linux: `stat -Lc '%g'`; macOS: `stat -Lf '%g'`):

```bash
case "$(uname -s)" in
  Linux) export DOCKER_SOCK_GID="$(stat -Lc '%g' /var/run/docker.sock)" ;;
  Darwin) export DOCKER_SOCK_GID="$(stat -Lf '%g' /var/run/docker.sock)" ;;
  *) echo "Unsupported host OS" >&2; exit 1 ;;
esac
docker compose up -d
# Dozzle: http://localhost:8080
```

## Hardening tips

- Add `clients.allowed_cidrs` to restrict which source IPs can reach the sockguard TCP listener within the Docker network.
- Put Dozzle behind its own authentication (`DOZZLE_AUTH_PROVIDER`). Anyone who can open the UI can read every container's logs.
- Switch to mTLS TCP (`listen.tls`) for stronger in-network authentication if your Dozzle deployment supports client certificates.
