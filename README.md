<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="sockguard-logo-dark.png">
  <img src="sockguard-logo.png" alt="sockguard" width="180">
</picture>

<h1 id="sockguard">sockguard</h1>

**Control what gets through. A default-deny Docker socket proxy built in Go.**

</div>

<p align="center">
  <!-- row 1, identity -->
  <a href="https://github.com/CodesWhat/sockguard/releases"><img src="https://img.shields.io/github/v/release/CodesWhat/sockguard?include_prereleases&label=release" alt="Release"></a>
  <a href="https://github.com/orgs/CodesWhat/packages/container/package/sockguard"><img src="https://img.shields.io/badge/platforms-amd64%20%7C%20arm64%20%7C%20arm%2Fv7-informational?logo=linux&logoColor=white" alt="Multi-arch"></a>
  <a href="https://github.com/orgs/CodesWhat/packages/container/package/sockguard"><img src="https://img.shields.io/docker/image-size/codeswhat/sockguard/latest?logo=docker&logoColor=white&label=image%20size" alt="Image size"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-C9A227" alt="License MIT"></a>
  <br>
  <!-- row 2, quality/security -->
  <a href="https://github.com/CodesWhat/sockguard/actions/workflows/ci-verify.yml"><img src="https://github.com/CodesWhat/sockguard/actions/workflows/ci-verify.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/CodesWhat/sockguard/actions/workflows/quality-integration.yml"><img src="https://github.com/CodesWhat/sockguard/actions/workflows/quality-integration.yml/badge.svg?branch=main" alt="Integration"></a>
  <a href="https://github.com/CodesWhat/sockguard/actions/workflows/quality-fuzz-nightly.yml"><img src="https://github.com/CodesWhat/sockguard/actions/workflows/quality-fuzz-nightly.yml/badge.svg?branch=main" alt="Nightly fuzz"></a>
  <a href="https://github.com/CodesWhat/sockguard/actions/workflows/security-grype.yml"><img src="https://github.com/CodesWhat/sockguard/actions/workflows/security-grype.yml/badge.svg?branch=main" alt="Weekly Grype"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/CodesWhat/sockguard"><img src="https://img.shields.io/ossf-scorecard/github.com/CodesWhat/sockguard?label=openssf+scorecard&style=flat" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/14030"><img src="https://www.bestpractices.dev/projects/14030/badge" alt="OpenSSF Best Practices"></a>
  <a href="https://qlty.sh/gh/CodesWhat/projects/sockguard"><img src="https://qlty.sh/badges/5a115b54-7404-4e0e-b09d-2652fb1816e5/maintainability.svg" alt="Maintainability"></a>
  <a href="https://codecov.io/gh/CodesWhat/sockguard"><img src="https://codecov.io/gh/CodesWhat/sockguard/graph/badge.svg" alt="Coverage"></a>
  <a href="https://pkg.go.dev/github.com/codeswhat/sockguard/v3"><img src="https://pkg.go.dev/badge/github.com/codeswhat/sockguard/v3.svg" alt="Go Reference"></a>
  <a href="https://github.com/CodesWhat/sockguard/actions/workflows/quality-mutation-monthly.yml"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/CodesWhat/sockguard/badges/mutation-score.json" alt="Mutation score"></a>
  <br>
  <!-- row 3, social proof -->
  <a href="https://github.com/CodesWhat/sockguard/releases"><img src="https://img.shields.io/github/downloads/CodesWhat/sockguard/total?label=downloads" alt="Release downloads"></a>
  <a href="https://github.com/CodesWhat/sockguard/pkgs/container/sockguard"><img src="https://img.shields.io/badge/GHCR-image-2ea44f?logo=github&logoColor=white" alt="GHCR"></a>
  <a href="https://hub.docker.com/r/codeswhat/sockguard"><img src="https://img.shields.io/docker/pulls/codeswhat/sockguard?logo=docker&logoColor=white&label=Docker+Hub" alt="Docker Hub pulls"></a>
  <a href="https://quay.io/repository/codeswhat/sockguard"><img src="https://img.shields.io/badge/Quay.io-image-ee0000?logo=redhat&logoColor=white" alt="Quay.io"></a>
  <a href="https://github.com/CodesWhat/sockguard/stargazers"><img src="https://img.shields.io/github/stars/CodesWhat/sockguard?style=flat" alt="Stars"></a>
  <a href="https://github.com/CodesWhat/sockguard/issues"><img src="https://img.shields.io/github/issues/CodesWhat/sockguard?style=flat" alt="Issues"></a>
  <a href="https://github.com/CodesWhat/sockguard/discussions"><img src="https://img.shields.io/github/discussions/CodesWhat/sockguard?style=flat" alt="Discussions"></a>
  <a href="https://github.com/sponsors/CodesWhat"><img src="https://img.shields.io/badge/Sponsor-ea4aaa?logo=githubsponsors&logoColor=white" alt="Sponsor"></a>
</p>

<hr>

CodesWhat develops and maintains Sockguard at [getsockguard.com](https://www.getsockguard.com/).
This is a separate project from [Buildkite's Sockguard](https://github.com/buildkite/sockguard), which was archived in 2021.

> [!NOTE]
> **v3.6.6 is the latest stable release.** It fixes false readiness reports, missed failover endpoints and 502s when another client disconnects during an inspect. v3.6 can hold a create that goes past a limit for an operator, force container settings, and limit networks, container names and Swarm addresses. Some config files that v3.5 loaded are now refused, so read [Upgrading to v3.6](https://getsockguard.com/docs/migration#upgrading-to-v36) first. Only the 3.6.x line gets security fixes. See [CHANGELOG.md](CHANGELOG.md) for the release notes.

<h2 align="center">Contents</h2>

- [Documentation](#documentation)
- [Quick Start](#quick-start)
- [Why Sockguard](#why-sockguard)
- [Features](#features)
- [Supported Profiles](#supported-profiles)
- [Feature Comparison](#feature-comparison)
- [Configuration](#configuration)
- [CLI](#cli)
- [Migration](#migration)
- [Roadmap](#roadmap)
- [Star History](#star-history)
- [Built With](#built-with)
- [Community & Support](#community-support)
- [CodesWhat Ecosystem](#codeswhat-ecosystem)

<hr>

<h2 align="center" id="documentation">Documentation</h2>

| Resource | Link |
| --- | --- |
| Website | [getsockguard.com](https://getsockguard.com/) |
| Docs | [getsockguard.com/docs](https://getsockguard.com/docs) |
| Getting Started | [Getting Started](https://getsockguard.com/docs/getting-started) |
| Configuration | [Configuration guides](https://getsockguard.com/docs/configuration), [request body settings](https://getsockguard.com/docs/request-body-policy), [environment variables](https://getsockguard.com/docs/environment) |
| Multi-Host | [Multi-Host](https://getsockguard.com/docs/multi-host) |
| Swarm Manager Nodes | [Swarm Manager Nodes](https://getsockguard.com/docs/swarm) |
| Presets | [Presets](https://getsockguard.com/docs/presets) |
| Podman | [Podman](https://getsockguard.com/docs/podman) |
| Rootless Podman (Quadlet) | [Rootless Podman Quadlet](https://getsockguard.com/docs/rootless-quadlet) |
| Migration | [Migration](https://getsockguard.com/docs/migration) |
| Roadmap | See [Roadmap](#roadmap) section below, and the [docs roadmap](https://getsockguard.com/docs/roadmap) |
| CIS Docker Benchmark | [CIS Docker Benchmark](https://getsockguard.com/docs/cis-docker-benchmark) |
| Admin API | [Admin API](https://getsockguard.com/docs/admin) |
| Observability | [Observability](https://getsockguard.com/docs/observability) |
| Security Model | [Security Model](https://getsockguard.com/docs/security) |
| Image Verification | [Image Verification](https://getsockguard.com/docs/verification) |
| Changelog | [`CHANGELOG.md`](CHANGELOG.md) |
| Contributing | [Setup, local website/docs servers, and production routing checks](CONTRIBUTING.md#development-setup) |
| Code of Conduct | [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |
| Governance | [`GOVERNANCE.md`](GOVERNANCE.md) |
| Security Assurance | [`SECURITY-ASSURANCE.md`](SECURITY-ASSURANCE.md) |
| Security Policy | [`SECURITY.md`](SECURITY.md) |
| Issues | [GitHub Issues](https://github.com/CodesWhat/sockguard/issues) |
| Discussions | [GitHub Discussions](https://github.com/CodesWhat/sockguard/discussions) |

<hr>

<h2 align="center" id="quick-start">Quick Start</h2>

For a new installation, start with the [Unix socket and policy guide](https://www.getsockguard.com/docs/getting-started#installation). The starter policy allows ping and version checks. Add rules for your workload. If Sockguard is already running, restart it after updating the policy so it loads the new rules before you connect clients. Hot reload is off by default. The example below is for migrating a client that still needs plaintext TCP on a private Docker network.

```yaml
# docker-compose.yml
services:
  sockguard:
    image: codeswhat/sockguard:latest
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    group_add:
      - "${DOCKER_SOCK_GID:?set to the GID of /var/run/docker.sock}"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      - SOCKGUARD_LISTEN_ADDRESS=:2375
      - SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true
      - SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true
      - SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION=true
      - CONTAINERS=1
      - IMAGES=1
      - EVENTS=1

  # Your app talks to tcp://sockguard:2375 over the compose network
  # instead of mounting /var/run/docker.sock.
  drydock:
    image: codeswhat/drydock:latest
    depends_on:
      - sockguard
    ports:
      - "127.0.0.1:3000:3000"
    environment:
      - DD_WATCHER_LOCAL_HOST=sockguard
      - DD_WATCHER_LOCAL_PORT=2375
      # Local use only. Set up Basic Auth or OIDC in Drydock before exposing it.
      - DD_ANONYMOUS_AUTH_CONFIRM=true
```

For all three Compose examples, set `DOCKER_SOCK_GID` to the numeric group of the Docker socket.

- For Docker Engine on Linux, run `export DOCKER_SOCK_GID=$(stat -Lc '%g' /var/run/docker.sock)`.
- Docker Desktop for Linux exposes `~/.docker/desktop/docker.sock` to the host CLI. Read the group from the mount as Sockguard sees it in the VM with `export DOCKER_SOCK_GID=$(docker --context desktop-linux run --rm --network none --user 65532:65532 -v /var/run/docker.sock:/var/run/docker.sock:ro busybox:1.37 stat -Lc '%g' /var/run/docker.sock)`.
- For Docker Desktop on macOS, enable “Allow the default Docker socket to be used” in Settings > Advanced, then run `export DOCKER_SOCK_GID=$(stat -Lf '%g' /var/run/docker.sock)`.

By default sockguard listens on loopback TCP `127.0.0.1:2375`, not on all interfaces. Non-loopback TCP now requires mutual TLS via `listen.tls` by default.

The compose example above opts into **legacy plaintext TCP** so migration from `tecnativa/docker-socket-proxy` and `linuxserver/socket-proxy` still works on a private Docker network. A non-loopback plaintext listener requires **two** deliberate acknowledgments, `SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true` (unencrypted transport) and `SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true` (any host that can reach the port can impersonate a client), so a single fat-fingered flag cannot expose it. It also opts into `SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION=true` because broad `CONTAINERS=1` / `IMAGES=1` compatibility includes container process-list, raw archive/export, and log/attach streaming endpoints. Do not publish that plaintext listener to the host or Internet, and remove the read-exfil opt-in once you migrate to tighter YAML list/inspect rules.

If you run sockguard directly on a host, keep `SOCKGUARD_LISTEN_ADDRESS=127.0.0.1:2375`, configure `listen.tls` for remote TCP, or switch to `SOCKGUARD_LISTEN_SOCKET` to avoid a network listener entirely.

<details>
<summary>Container runtime hardening</summary>

Sockguard runs as UID 65532 (Chainguard `nonroot`) inside the container. On stock Linux Docker hosts where `/var/run/docker.sock` is `0660 root:docker`, add the container to the socket's numeric group ID with `group_add` or run Sockguard as a user/group that can open the socket. For this class of tool, the meaningful hardening levers are the proxy policy, a read-only root filesystem, dropped capabilities, `no-new-privileges`, and the host runtime's seccomp/AppArmor/SELinux confinement.

The examples in this README already opt into the container-level controls sockguard actually benefits from:

- `read_only: true`
- `cap_drop: [ALL]`
- `security_opt: ["no-new-privileges:true"]`

Before you allow builds, image loads or `docker cp`, give Sockguard [temporary storage for uploads](https://getsockguard.com/docs/request-body-policy#temporary-storage-for-uploads). A read-only container has none.

On Linux, one common pattern is:

```yaml
group_add:
  - "${DOCKER_SOCK_GID:?set this to the numeric group owner of /var/run/docker.sock}"
```

Keep Docker's default seccomp profile or replace it with a stricter custom profile via `security_opt`. On AppArmor or SELinux hosts, keep the runtime's default confinement enabled or replace it with a stricter host policy. If the host runs rootless dockerd, a compromised Docker API client inherits the daemon's reduced authority instead of full host root.

</details>

<details>
<summary>mTLS TCP mode (recommended for remote TCP)</summary>

```yaml
services:
  sockguard:
    image: codeswhat/sockguard:latest
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    group_add:
      - "${DOCKER_SOCK_GID:?set to the GID of /var/run/docker.sock}"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./certs:/certs:ro
    environment:
      - SOCKGUARD_LISTEN_ADDRESS=:2376
      - SOCKGUARD_LISTEN_TLS_CERT_FILE=/certs/server-cert.pem
      - SOCKGUARD_LISTEN_TLS_KEY_FILE=/certs/server-key.pem
      - SOCKGUARD_LISTEN_TLS_CLIENT_CA_FILE=/certs/client-ca.pem
      - SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION=true
      - CONTAINERS=1
```

Non-loopback TCP without `listen.tls` fails startup unless you explicitly set `SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true`.
Sockguard's server-side TLS minimum for `listen.tls` is TLS 1.3, so remote clients must support TLS 1.3.
If one client CA issues multiple workloads, narrow the trusted set further in YAML with `listen.tls.common_names`, `dns_names`, `ip_addresses`, `uri_sans`, and/or `public_key_sha256_pins` so any CA-issued client cert is not automatically accepted.

</details>

<details>
<summary>Unix socket mode (filesystem-bounded access)</summary>

If you prefer to expose sockguard as a unix socket (no network surface at all), opt in by setting `SOCKGUARD_LISTEN_SOCKET` and sharing the socket via a named volume:

```yaml
services:
  sockguard:
    image: codeswhat/sockguard:latest
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    group_add:
      - "${DOCKER_SOCK_GID:?set to the GID of /var/run/docker.sock}"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - sockguard-socket:/var/run/sockguard
    environment:
      - SOCKGUARD_LISTEN_SOCKET=/var/run/sockguard/sockguard.sock
      - SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION=true
      - CONTAINERS=1

  your-app:
    image: your-app:latest
    user: "65532:65532" # must match the socket's owner
    depends_on:
      - sockguard
    volumes:
      - sockguard-socket:/var/run/sockguard:ro
    environment:
      - DOCKER_HOST=unix:///var/run/sockguard/sockguard.sock

volumes:
  sockguard-socket:
```

Sockguard hardens its own unix socket to `0600` owner-only permissions by default. `listen.socket_mode` accepts exactly two values: `0600` (the default, no ownership fields needed) or `0660` with an explicit `listen.socket_gid`, so a group-shared socket is always a deliberate per-listener choice. Any other mode is rejected at startup instead of being applied.

The named-volume quick start creates that socket and its parent directory as UID/GID `65532`. A non-root consumer must therefore run as UID `65532` (as the Portwing examples do); a root consumer can also connect. If an application must keep another UID, run Sockguard with that same UID against a pre-owned bind-mounted directory, share the socket with `listen.socket_mode: "0660"` plus an explicit `listen.socket_gid` (and `listen.socket_uid` to chown the freshly bound socket) from a directory that group can enter, or use an authenticated TCP listener instead. Drydock runs as UID 1000, so the [Drydock example](examples/compose/drydock/) uses TCP. That listener has no TLS or client authentication, so keep it on a private network and don't publish its port.

</details>

<hr>

<h2 align="center" id="why-sockguard">Why Sockguard</h2>

The Docker socket is **root access to your host**. Every container with socket access can escape containment, mount the host filesystem, and pivot to other containers. Yet tools like Traefik, Portainer, and drydock need socket access to function.

Most existing socket proxies stop at method/path or regex filtering. Tecnativa gates broad Docker API sections; LinuxServer adds explicit Podman/libpod families; wollomatic adds regex allowlists, caller admission, bind-source restrictions, JSON logs, and a watchdog; 11notes ships a fixed allow-most-reads proxy over Unix and TCP; and CetusGuard pairs default-deny regex rules with mTLS, native libpod routes, and multiple listeners. Sockguard goes further on body-aware policy enforcement, per-client profiles, ownership isolation, and read-side visibility/redaction, and as of v1.6.0 also covers native `/libpod` routes and multiple independently scoped listeners.

<hr>

<h2 align="center" id="features">Features</h2>

| Feature | Description |
|---|---|
| **Default-Deny Posture** | Blocks everything unless a rule allows it, so no match means deny. [Docs](https://getsockguard.com/docs/security) |
| **Granular Control** | Allow start and stop while blocking create and exec, with per-operation POST rules. [Docs](https://getsockguard.com/docs/configuration) |
| **Operator Approvals** | Opt-in `hold` rules wait a bounded time for operator approval, then forward the call. An expired wait returns `403 approval_pending` for a retry. An `over_limit` block asks only about a container create past a capability, image or resource limit. [Docs](https://getsockguard.com/docs/approvals) |
| **YAML Configuration** | Declarative rules with glob paths, first-match-wins, and bundled presets for common Docker clients. [Docs](https://getsockguard.com/docs/configuration) |
| **Structured Access Logging** | JSON access logs record the decision, matched rule, raw and normalized path, request ID and client. [Docs](https://getsockguard.com/docs/configuration#logging-and-audit) |
| **mTLS for Remote TCP** | Non-loopback TCP listeners require mutual TLS by default. [Docs](https://getsockguard.com/docs/configuration) |
| **Client ACL Primitives** | Tell callers apart by source CIDR, certificate, unix peer or header credential, and give each its own profile. [Docs](https://getsockguard.com/docs/configuration) |
| **Safe Inspect Strategy** | Visibility checks share a short-lived cache, while ownership checks always inspect current Docker state. [Docs](https://getsockguard.com/docs/security) |
| **Request Inspection** | Checks the bodies and queries of create, exec, build, pull, swarm and plugin writes before the daemon sees them. [Docs](https://getsockguard.com/docs/security) |
| **Protected exec targets** | In enforce mode, containers labeled `com.sockguard.exec=deny` refuse exec create and start. [Docs](https://getsockguard.com/docs/security) |
| **Image Trust** | Require a keyed or keyless signature on container and Swarm service images. Sockguard accepts classic cosign signatures and Cosign 3 bundles that sign the repository and digest. [Signing example](https://getsockguard.com/docs/request-body-policy#image-signatures) |
| **Owner Label Isolation** | Stamps owner labels on supported creates and, depending on ownership scope and rollout mode, denies access to resources owned by anyone else. [Docs](https://getsockguard.com/docs/security) |
| **Visibility-Controlled Reads** | Redacts sensitive metadata by default and hides resources from list and inspect per client. [Docs](https://getsockguard.com/docs/security) |
| **Body-Blind Write Guardrail** | Startup validation, and some request-time checks, refuse routes Sockguard can't inspect until you set `insecure_allow_body_blind_writes`. [Docs](https://getsockguard.com/docs/security) |
| **Tecnativa Compatible** | Drop-in replacement for the Tecnativa env var surface, including section vars and `ALLOW_RESTARTS`. [Docs](https://getsockguard.com/docs/migration) |
| **Rollout Modes** | Per-profile `enforce`, `warn` or `audit` mode lets you stage a tighter policy without breaking callers. [Docs](https://getsockguard.com/docs/configuration#rollout-modes) |
| **Hot-Reload + Policy Versioning** | With `reload.enabled: true`, reloads the config on file change or `SIGHUP` with an atomic swap and a policy generation counter. [Docs](https://getsockguard.com/docs/configuration) |
| **Admin API** | Opt-in `POST /admin/validate` and `GET /admin/policy/version` check candidate policy and report the active one. [Docs](https://getsockguard.com/docs/admin) |
| **Policy Diff** | Opt-in `POST /admin/policy/diff` lists what a candidate config would change, without applying it. [Docs](https://getsockguard.com/docs/admin) |
| **Compliance Report** | `sockguard report` maps a config to CIS Docker Benchmark controls with per-control evidence. [Docs](https://getsockguard.com/docs/compliance-report) |
| **Signed Policy Bundles** | `sockguard serve --policy-bundle-trust-config` requires a signed policy file, verified at startup and on every reload. [Docs](https://getsockguard.com/docs/security) |
| **Minimal Attack Surface** | Distroless image with no shell or package manager, running as UID 65532, cosign-signed with SBOM and provenance. [Docs](https://getsockguard.com/docs/verification) |
| **Streaming-Safe** | Keeps logs, attach and events streams working, with idle timeouts that reap forgotten sessions. [Docs](https://getsockguard.com/docs/configuration) |
| **Health, Watchdog + Readiness** | `/health`, a built-in image healthcheck, an optional Docker socket watchdog, systemd `sd_notify` and a `/ready` probe that checks the daemon answers. [Docs](https://getsockguard.com/docs/observability) |
| **Upstream Request Timeout** | `upstream.request_timeout` (default `60s`) bounds each request so a hung daemon returns an error, not a hang. Streaming endpoints are exempt. [Docs](https://getsockguard.com/docs/configuration) |
| **Prometheus Metrics** | Opt-in `/metrics` endpoint with request, deny, latency, throttle, reload and watchdog series. [Docs](https://getsockguard.com/docs/observability) |
| **Trace/Log Correlation** | Logs the trace ID, parent ID and sampled flag from W3C `traceparent`, with optional OTLP/HTTP span export. [Docs](https://getsockguard.com/docs/observability) |
| **Battle-Tested** | 96%+ statement coverage, race-detector clean, monthly mutation testing with smaller jobs for large packages, and [nightly fuzzing](https://github.com/CodesWhat/sockguard/blob/main/.github/ci-fuzzers-nightly.json). [Docs](https://getsockguard.com/docs/security#test-evidence) |

<hr>

<h2 align="center" id="supported-profiles">Supported Profiles</h2>

### Bundled presets (48)

[drydock](app/configs/drydock.yaml) · [drydock with self-update](app/configs/drydock-with-selfupdate.yaml) · [drydock with compose](app/configs/drydock-with-compose.yaml) · [drydock with build](app/configs/drydock-with-build.yaml) · [drydock with mediated build](app/configs/drydock-with-mediated-build.yaml) · [Portwing](app/configs/portwing.yaml) · [Portwing with exec](app/configs/portwing-with-exec.yaml) · [Portwing with compose](app/configs/portwing-with-compose.yaml) · [Portwing with build](app/configs/portwing-with-build.yaml) · [Portwing with mediated build](app/configs/portwing-with-mediated-build.yaml) · [Traefik](app/configs/traefik.yaml) · [caddy-docker-proxy](app/configs/caddy-docker-proxy.yaml) · [TSDProxy](app/configs/tsdproxy.yaml) · [Portainer](app/configs/portainer.yaml) · [Watchtower](app/configs/watchtower.yaml) · [Homepage](app/configs/homepage.yaml) · [Glance](app/configs/glance.yaml) · [Homarr](app/configs/homarr.yaml) · [Diun](app/configs/diun.yaml) · [WUD](app/configs/wud.yaml) · [docker-volume-backup](app/configs/docker-volume-backup.yaml) · [Ofelia](app/configs/ofelia.yaml) · [Autoheal](app/configs/autoheal.yaml) · [read-only](app/configs/readonly.yaml) · [Podman read-only](app/configs/podman-readonly.yaml) · [CIS Docker Benchmark](app/configs/cis-docker-benchmark.yaml) · [GitHub Actions self-hosted runner](app/configs/github-actions-runner.yaml) · [GitLab Runner](app/configs/gitlab-runner.yaml) · [Dozzle](app/configs/dozzle.yaml) · [Dozzle with actions](app/configs/dozzle-with-actions.yaml) · [Dozzle with shell](app/configs/dozzle-with-shell.yaml) · [Vector](app/configs/vector.yaml) · [CrowdSec](app/configs/crowdsec.yaml) · [Telegraf](app/configs/telegraf.yaml) · [Netdata](app/configs/netdata.yaml) · [Uptime Kuma](app/configs/uptime-kuma.yaml) · [Beszel](app/configs/beszel.yaml) · [Arcane](app/configs/arcane.yaml) · [Arcane with management](app/configs/arcane-with-management.yaml) · [Dockhand and Hawser](app/configs/dockhand.yaml) · [Docker MCP server](app/configs/docker-mcp.yaml) · [Nextcloud HaRP](app/configs/nextcloud-harp.yaml) · [authentik](app/configs/authentik.yaml) · [Dockge](app/configs/dockge.yaml) · [Komodo](app/configs/komodo.yaml) · [Komodo with deploy](app/configs/komodo-with-deploy.yaml) · [Jenkins](app/configs/jenkins.yaml) · [Woodpecker CI](app/configs/woodpecker.yaml)

Portwing and Portwing with exec run against the live consumer in CI through the tri-tool harness. The base Dozzle preset passed all seven hosted checks against Sockguard 3.0.0. Uptime Kuma, Beszel, read-only Arcane and Dockge passed local and CI checks. CI also exercised Komodo monitoring, Jenkins inbound agents and the Woodpecker Docker backend. The per-preset table gives the tested versions and workflows. [Consumer conformance status](https://getsockguard.com/docs/presets#consumer-conformance-status)

Two more bundled configs ship alongside the workload presets and are not counted above, because neither one is a policy for a particular client. [`multi-listener.yaml`](app/configs/multi-listener.yaml) is a working example of the `listeners:` surface. [`discovery.yaml`](app/configs/discovery.yaml) is a deny-everything policy running in `mode: audit`, for harvesting a real allowlist from a client whose call surface you don't know yet. It forwards every request it logs as `would_deny`, so it is a bootstrapping aid on a dedicated socket and never a production policy.

### Ready-to-run compose examples

[drydock](examples/compose/drydock/) · [Portwing](examples/compose/portwing/) · [Portwing + drydock (tri-tool)](examples/compose/tri-tool/) · [Traefik](examples/compose/traefik/) · [Portainer](examples/compose/portainer/) · [Watchtower](examples/compose/watchtower/) · [Homepage](examples/compose/homepage/) · [Homarr](examples/compose/homarr/) · [Diun](examples/compose/diun/) · [Autoheal](examples/compose/autoheal/) · [GitHub Actions self-hosted runner](examples/compose/github-actions-runner/) · [GitLab Runner](examples/compose/gitlab-runner/) · [CIS Docker Benchmark gate](examples/compose/cis-docker-benchmark/) · [multi-host failover](examples/compose/multi-host/) · [Dozzle](examples/compose/dozzle/) · [Uptime Kuma](examples/compose/uptime-kuma/) · [Beszel](examples/compose/beszel/) · [Arcane](examples/compose/arcane/) · [Dockge](examples/compose/dockge/) · [Komodo](examples/compose/komodo/) · [Jenkins](examples/compose/jenkins/) · [Woodpecker CI](examples/compose/woodpecker/)

Each example pairs a downstream Docker API consumer with a `sockguard.yaml` overlay and a short README covering audience, exposed API surface, and security tradeoffs.

### Policy surfaces

Bind-mount grants use exact daemon-host paths. List each trusted source and keep
its path and ancestors under operator control on each eligible host. See the
[host path grant requirements](https://getsockguard.com/docs/security#host-path-grants).

Rules can cover method/path filters, body-aware write inspection, declarative admission mutation (fail-closed label injection, image and bind-source remapping, and forced container settings), read-side redaction and visibility, per-client profile selection, rate limits, concurrency caps, owner-label isolation, rollout modes, hot reload, signed policy bundles, and admin validation.

Use [resource ceilings](https://getsockguard.com/docs/request-body-policy#resource-ceilings)
to require bounded memory, CPU and PID limits on container creates, permitted
updates and Swarm service writes. Configure create and update separately.
The same policy can cap container memory plus swap and client-supplied log
buffer sizes where the API supports them.

<hr>

<a id="comparison"></a>
<h2 align="center" id="feature-comparison">Feature Comparison</h2>

<details>
<summary><strong>How does Sockguard compare to other Docker socket proxies?</strong></summary>

How we stack up against other Docker socket proxies. Versions checked 2026-12-25: Tecnativa `docker-socket-proxy` v0.6.0, LinuxServer `docker-socket-proxy` 3.4.10-r0-ls110, wollomatic `socket-proxy` 1.14.0, 11notes `docker-socket-proxy` v2.2.0, hectorm `cetusguard` v1.2.1, `yorvolabs/yorvogate` v0.5.3. Each claim was read from that release's source or README on that date; later upstream releases can change it.

| Feature | Tecnativa | LinuxServer | wollomatic | 11notes | CetusGuard | YorvoGate | **Sockguard** |
|---------|:---------:|:-----------:|:----------:|:-------:|:----------:|:----------:|:-------------:|
| Method + path filtering | ✅ | ✅ | ✅ (regex) | Read-only by default (opt-in containers-only mode) | ✅ (regex) | ✅ (endpoint groups on trusted listeners, per-endpoint rules per scope) | ✅ |
| Granular container write ops | Documented only (POST gate blocks them) | Partial (ALLOW_* vars) | Via regex | Start/stop only (opt-in containers-only mode) | Via regex | ✅ (create rules; other container writes limited to the scope's own containers) | ✅ |
| Request body inspection | ❌ | ❌ | Partial (bind-mount restrictions) | ❌ | ❌ | ✅ (bodies decoded into the Docker Engine's own types, unknown fields refused, MemorySwap checked) | ✅ (container, exec, image, build, volume, network, secret, config, service, swarm, node, plugin) |
| Query-string rule matching | ❌ | ❌ | ❌ | ❌ | ✅ (regex over the sorted query, v1.2.0) | ✅ (per-endpoint query parameter allowlist, any other refused) | ✅ (match.query per key, exact or * values) |
| Per-client policies | ❌ | ❌ | Partial (IP/hostname + labels) | ❌ | ❌ | ✅ (scopes by token, client certificate or own socket, optional peer user) | ✅ (CIDR + labels + cert selectors incl. SPKI + unix peer + header credentials) |
| Resource owner labels | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (per-scope owner label and name prefixes) | ✅ (workload + control plane) |
| Remote TCP mTLS (listener) | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ (TLS 1.3, mTLS required off loopback unless plaintext is acknowledged) | ✅ (TLS 1.3) |
| Remote daemon upstream (TLS) | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ (upstream must be a unix socket) | ✅ (active/passive failover) |
| Read-side visibility / redaction | ❌ | ❌ | ❌ | Partial (targets 7 risky GETs; the image-export pattern misses both real shapes; its image-inspect misfire, [11notes #12](https://github.com/11notes/docker-socket-proxy/issues/12), was fixed in v2.1.6) | ❌ | Partial (lists limited to the scope's own objects; info and version are allow-lists) | ✅ (visibility + protected JSON redaction) |
| Structured access logs | ❌ | ❌ | ✅ (JSON option) | ❌ | ❌ | ✅ (JSON decisions with request ID) | ✅ (request + trace correlation) |
| Dedicated audit log schema | ❌ | ❌ | ❌ | ❌ | ❌ | Partial (versioned JSON log schema, machine-readable refusal codes with per-field problems, no separate audit log) | ✅ (opt-in, JSON schema + reason codes) |
| Prometheus metrics | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (admin listener, loopback or unix socket) | ✅ (opt-in, socket-proxy metrics) |
| Active upstream watchdog | ❌ | ❌ | ✅ | Partial (checks Docker every 10 s and logs changes, v2.2.0) | ❌ | Partial (readiness check pings Docker, at most once a second) | ✅ (opt-in watchdog; /health answers by default) |
| Trace/log correlation | ❌ | ❌ | ❌ | ❌ | ❌ | Partial (forwards traceparent to Docker, logs carry a request ID) | ✅ (W3C traceparent) |
| YAML config | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ |
| Tecnativa env compat | N/A | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Rate limits / concurrency caps | ❌ | ❌ | ❌ | ❌ | ❌ | Partial (per-scope in-flight request and connection limits, no rate limit over time) | ✅ (per-profile token-bucket + global priority gate) |
| Rollout modes (enforce / warn / audit) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ (none documented at v0.5.3) | ✅ (per-profile shadow + would_deny audit) |
| Operator approval of held requests | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (bounded scope policy, single-use approvals, Unix admin socket, signed webhook) | ✅ (opt-in: hold rules, digest-bound single-use approvals, approve-and-remember rule suggestions, signed notify-only webhook, CLI) |
| Signed policy bundles | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ (releases are cosign-signed, policy bundles are not documented) | ✅ (cosign keyed + keyless, Rekor inclusion) |
| Container image trust | ❌ | ❌ | ❌ | ❌ | ❌ | Partial (pull registry and platform allowlists, image load name checks, no signature verification documented) | ✅ (cosign keyed + keyless, enforce / warn) |
| Podman native libpod API | ❌ | ✅ | Via manual regex | ❌ | ✅ | ❌ (not documented, certified for Docker Engine 29 only) | ✅ (default-deny /libpod coverage incl. pod lifecycle) |
| Multiple main listeners | ❌ | ❌ | ❌ | ✅ (Unix + TCP) | ✅ | ✅ (trusted and scoped listeners, unix or TCP) | ✅ (Unix and/or TCP, listener-scoped TLS + profiles) |
| Resource ceilings (memory / CPU / PIDs) | ❌ | ❌ | ❌ | ❌ (creates are refused) | ❌ | Partial (memory and PIDs on scoped listeners, no CPU cap) | ✅ (opt-in: memory, CPU and PIDs on creates, updates and Swarm services) |
| Image pull platform allowlist | ❌ | ❌ | ❌ (rules match the path only) | ❌ (pulls are refused) | ✅ (regex on the query) | ✅ (host platform plus a list, scoped listeners) | ✅ (opt-in: allowed_platforms) |
| Container healthcheck | ❌ | ❌ | Partial (bundled binary, off by default) | ✅ (checks its own socket, not Docker) | ❌ | Partial (health endpoints on the admin listener) | ✅ (built into the image, checks Docker through /health) |
| Hot-reload + admin API | ❌ | ❌ | ❌ | ❌ | ❌ | Partial (SIGHUP reload and scope rescan, monitoring and Unix-socket approvals on the admin listener) | ✅ (opt-in, fsnotify/SIGHUP, validate endpoint, policy version) |

`11notes/docker-socket-proxy` takes a deliberately narrow stance: it allows most Docker API reads, targets seven sensitive GET surfaces for blocking (its image-export pattern matches neither real export shape, and the same style of pattern misfired on image inspect in [11notes #12](https://github.com/11notes/docker-socket-proxy/issues/12), fixed in v2.1.6), and refuses writes by default. Its opt-in `SOCKET_PROXY_CONTAINERS_ONLY` mode (v2.2.0) instead allows only container start and stop and refuses reads. Sockguard instead starts from a configurable default deny, offers finer-grained redaction/visibility, and can authorize inspected writes. `hectorm/cetusguard` is the closest in spirit: default-deny regex rules (matched against the path, or the path plus a sorted query when the pattern contains `\?`, since v1.2.0) plus frontend/backend mTLS, native libpod families, and multiple frontend addresses. Sockguard is stronger on request-body inspection, per-client profiles, ownership, read filtering, metrics, hot reload, and health-checked upstream failover; v1.6.0 closed the libpod and multi-listener gaps that were CetusGuard's remaining advantages. `yorvolabs/yorvogate` decodes request bodies into Docker Engine types, scopes each client to a Compose project by credential header, dedicated socket or client certificate, and checks a per-scope query allowlist. Its v0.5.0 release adds single-use approvals through a Unix admin socket for requests within a second, wider policy. It also adds signed webhook notifications and scope expiry with optional cleanup of owned objects. YorvoGate uses a Unix-socket upstream and certifies Docker Engine 29. See [Versions, scope and sources](https://www.getsockguard.com/compare/yorvogate) for the releases behind this comparison. [YorvoGate v0.5.0 release notes](https://github.com/yorvolabs/yorvogate/releases/tag/v0.5.0). The [docs comparison guide](https://getsockguard.com/docs/comparison) links the feature matrix, migration guidance and tested client workflows. The full evidence and resulting priorities are in the [roadmap](https://getsockguard.com/docs/roadmap).

</details>

<hr>

<h2 align="center" id="configuration">Configuration</h2>

### Environment Variables (Tecnativa-compatible)

```bash
CONTAINERS=1    # Allow /containers/** (GET/HEAD when POST=0)
IMAGES=0        # Deny /images/**
SERVICES=1      # Allow /services/** (GET/HEAD when POST=0)
EVENTS=1        # Allow /events (default)
POST=0          # Read-only mode

# Granular container writes still work even when POST=0
ALLOW_START=1
ALLOW_STOP=1
ALLOW_RESTARTS=1

# Compat aliases
SOCKET_PATH=/var/run/docker.sock
LOG_LEVEL=warning
```

Compat env vars only generate rules while the effective ruleset still matches Sockguard's built-in defaults. The check is on the rules themselves, not on whether you supplied a config file, so an explicit `rules:` block that happens to be byte-identical to the default still activates it; a `rules:` block that differs from the default wins outright and no compat rules are generated. Broad compat reads (`CONTAINERS=1`, `IMAGES=1`, `POST=0`) that pull in process-list, raw archive/export, and log/attach streaming also need `SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION=true`; see the [configuration reference](https://getsockguard.com/docs/configuration) for the full env-var surface. Signed-policy mode does not permit rule generation after signature verification, so any section, `POST`, `GRPC`/`SESSION`, or `ALLOW_*` compatibility variable causes startup to fail. Translate those grants into the signed YAML first.

`CONTAINERS=1` with `POST=1`, or `ALLOW_DELETE=1` independently, preserves
the compatibility proxy's full container-removal surface: force removal,
anonymous-volume removal, and legacy link removal. Use YAML plus
`request_body.container_remove` to narrow those controls.

### YAML Config (recommended)

```yaml
listen:
  address: 127.0.0.1:2375   # loopback TCP; use listen.socket or listen.tls for anything else

rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: GET, path: "/containers/json" }
    action: allow
  - match: { method: GET, path: "/containers/*/json" }
    action: allow
  - match: { method: POST, path: "/containers/*/start" }
    action: allow
  - match: { method: "*", path: "/**" }   # default-deny backstop
    action: deny
```

Trailing `/**` matches both the base path and any deeper path. For example, `/containers/**` matches `/containers` and `/containers/abc/json`.

Multiple independently scoped listeners are also supported. Replace `listen:` with a `listeners:` list (unix socket and/or mTLS TCP, any combination), each entry naming which `clients.profiles` it admits via `allowed_profiles`:

```yaml
listeners:
  - name: ci
    socket: /var/run/sockguard-ci.sock
    socket_mode: "0600"
    allowed_profiles: [ci]
  - name: ops
    address: 0.0.0.0:8443
    tls: { cert_file: ..., key_file: ..., client_ca_file: ... }
    allowed_profiles: [ops]
```

A client resolved to a profile outside the listener it connected on's `allowed_profiles` is denied, even if the base policy would otherwise allow it. See [`configs/multi-listener.yaml`](app/configs/multi-listener.yaml) for a complete working example and the [configuration reference](https://getsockguard.com/docs/configuration) for the full schema and reload semantics.

`upstream.flavor` names the engine behind the socket: `auto` (the default), `docker`, or `podman`. Every mode probes `GET /version` once per configured endpoint before listeners bind. Engine components and a `Server: Libpod/...` header identify Podman. `auto` fails startup on a failed or unrecognized probe or a mixed-engine failover set. An explicit flavor remains a fallback for a proxy that cannot identify its engine, but `docker` is rejected when any endpoint positively identifies Podman. This protects event filtering and Podman's extra `localhost/` image-name interpretation from a contradictory override.

Podman volume lists under owner or label-based visibility isolation, and volume prune under owner isolation, allow non-label filters only when every endpoint positively reports a released Podman version of 6.0.0 or later. Visibility isolation does not scope volume prune. Older, unknown and prerelease versions keep the label-only restriction. Only the `Podman Engine` component's release version enables the volume capability; a Libpod header alone cannot. The probe does not follow redirects. Configuration and derived capabilities are reload-immutable, so restart Sockguard as part of an upstream engine/version change.

Owner isolation refuses native Quadlet and artifact writes. Owner isolation and visibility policies also refuse their inventory, inspect, file and extraction reads because these resource types have no isolation model. This includes per-name operations and namespaced artifact references, as well as batch routes.

Plugin create archives must contain exactly one root configuration. Plugin pull and upgrade apply the same host IPC, host PID and all-device grants as archive creation. Image-inspect environment redaction also covers legacy Docker configurations. Exec-session inspection applies every configured visibility axis to its parent container.

Sockguard checks destructive query options on `DELETE /containers/**`. It inspects request bodies when a route policy or rule requires it. Examples include `containers/create`, `containers/*/update`, `exec`, `build`, `images/create`, `services/create` and `swarm/init`. It blocks privileged or host-bound workloads, non-allowlisted mounts, devices, and registries, and unsafe swarm/network controls. Response bodies are redacted (env, mount paths, topology, secrets) by default. None of that needs configuration to switch on.

Beyond these essentials, every knob is documented in full on the docs site rather than duplicated here:

- **[Configuration reference](https://getsockguard.com/docs/configuration)**: full YAML schema, request-body inspection, mTLS client selectors, per-client ACLs and profiles, rate limiting and concurrency caps, owner-label isolation, rollout modes, hot-reload, signed policy bundles, `insecure_*` opt-ins, response redaction, and config precedence (CLI flags > env vars > config file > defaults).
- **[Admin API](https://getsockguard.com/docs/admin)**: the `POST /admin/validate` CI gate and `GET /admin/policy/version`.
- **[Observability](https://getsockguard.com/docs/observability)**: Prometheus metrics, access/audit log fields, and trace/log correlation.
- **[Security model](https://getsockguard.com/docs/security)**: the defense-in-depth layers and known limitations.

Bundled presets and ready-to-run compose stacks are summarized in [Supported Profiles](#supported-profiles).

<hr>

<h2 align="center" id="cli">CLI</h2>

The container image is the supported install path; see the [getting-started guide](https://getsockguard.com/docs/getting-started). Native binaries are also attached to each [GitHub release](https://github.com/CodesWhat/sockguard/releases), with cosign signatures you can verify. Archives are published for Linux on amd64, arm64 and riscv64, and for Darwin on amd64 and arm64. The container image is amd64, arm64 and arm/v7. It has no riscv64 build, and the binary archives have no arm/v7 build. The arm/v7 image is tested in CI under emulation, not on real hardware.

Kubernetes users get a Helm chart as a signed OCI artifact for stable releases from the current line, starting with v3.0.0:

```bash
helm install sockguard oci://ghcr.io/codeswhat/charts/sockguard --version 3.6.6
```

See [Helm in the getting-started guide](https://getsockguard.com/docs/getting-started#helm) and [chart verification](https://getsockguard.com/docs/verification#verifying-the-helm-chart).

```bash
sockguard serve                                     # Start proxy (default)
sockguard validate -c sockguard.yaml                # Validate + print compiled rule table
sockguard validate --strict -c sockguard.yaml       # Also fail on unrecognized config keys
sockguard match -c sockguard.yaml -X GET --path /v1.45/containers/json
                                                    # Dry-run a single request through the rules
sockguard verify -c sockguard.yaml                  # Deployment preflight
sockguard healthcheck                               # Is the running proxy answering? (image HEALTHCHECK)
sockguard report -o markdown                        # CIS Docker Benchmark v1.6.0 configuration report
sockguard tls bootstrap --dir /etc/sockguard/tls --server-name HOST --client NAME
                                                    # Create a CA, server cert and client certs plus the listen.tls config
sockguard policy from-env                           # Print the YAML config for Tecnativa/LinuxServer variables
sockguard policy suggest --from access.log          # Suggest allow rules for policy misses in warn/audit logs
sockguard version                                   # Print version
```

`sockguard match` is the offline rule-evaluation probe. Point it
at a config and a `<method, path>` and it prints which rule fires,
what the normalized path looks like, and the reason (if any), so
you can sanity-check a ruleset before any traffic hits the proxy.
It applies the same hard process-list acknowledgment gate as the
running proxy. Output is text by default or JSON via `-o json`.
`--profile NAME` or `--source-ip IP` evaluates against a client profile
and reports its selection, rollout mode, ownership scope and response
policy from the config, plus a `not_inspected` list of what an offline
run never reads (request body, live resources). `--body-file PATH` (or `-`
for stdin) also runs the request-body inspectors on a sample body and reports
their allow or deny verdict and reason, listing the checks that need a live
daemon as not evaluated.

`sockguard tls bootstrap` writes a CA, a server certificate for `--server-name`
and one client certificate per `--client`, then prints the matching `listen.tls`
config and client profiles. Each profile denies all requests until you add
allow rules above its final deny rule.

`sockguard policy suggest --from <access-log>` reads JSON access logs from
`warn` or `audit` rollout. Only would-denies with
`reason_code: no_matching_allow_rule` are eligible for allow suggestions.
The command skips explicit deny and hold rules and refusals from other
checks, such as body inspection or ownership. Review the YAML snippet and
place each suggestion labeled with a named profile in that profile's
`rules:` under `clients.profiles`. Put suggestions for the root policy
in the top-level `rules:` list.

Use `sockguard verify` as a preflight. It loads the effective config, probes
the upstream API, checks TLS material and the keyless image-trust root when
configured, and attempts to probe listener health. An unreachable listener
or one that requires a mutual TLS client certificate can report `skip`
without failing the command. Any `fail` exits non-zero. Use `-o json` for
a machine-readable report. The same flag works with `approvals list`,
`approvals show` and `credential new`. Existing scripts can keep using
`--json` or, for `credential new`, `--format json`. For readiness, enable `health.readiness.enabled`
and require HTTP 200 from the running deployment's readiness endpoint
(`/ready` by default). The upstream must finish sending its response before
the probe deadline. A timeout or truncated response makes the probe fail even
if Docker sent HTTP 200.

<hr>

<a id="migrating-from-tecnativa"></a>
<h2 align="center" id="migration">Migration</h2>

<details>
<summary><strong>Migrating from Tecnativa or LinuxServer socket proxies</strong></summary>

Replace the image. Your current Tecnativa env surface maps over directly, with two explicit security acknowledgements for the non-loopback plaintext TCP listener plus a third for broad process-list, archive/export, or log/attach streaming parity:

```diff
 services:
   socket-proxy:
-    image: tecnativa/docker-socket-proxy
+    image: codeswhat/sockguard
     volumes:
       - /var/run/docker.sock:/var/run/docker.sock:ro
     environment:
       - SOCKGUARD_LISTEN_ADDRESS=:2375
       - SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true
+      - SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true
       - SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION=true
       - CONTAINERS=1
       - SERVICES=1
       - POST=0
```

LinuxServer's socket-proxy env surface is already Tecnativa-compatible for the broad section toggles Sockguard consumes. For tighter policies, migrate from broad env vars to YAML rules plus body-inspection settings. Finish that conversion before enabling signed-policy mode, which rejects rule-generating compatibility variables so unsigned environment state cannot change a verified policy.

</details>

<hr>

<h2 align="center" id="roadmap">Roadmap</h2>

Start with the [migration guide](https://www.getsockguard.com/docs/migration) before upgrading. The [roadmap](https://www.getsockguard.com/docs/roadmap) covers planned work and supported workflows. For individual patches and security fixes, see the [changelog](CHANGELOG.md). For help distinguishing canceled BuildKit calls from policy refusals, see the [logging guide](https://www.getsockguard.com/docs/observability).

| Release line | What changed |
| --- | --- |
| **v3.6** | Hold over-limit requests for approval, enforce container settings and limit network subnets, names and log destinations. |
| v3.5 | Control unknown fields on container creation and identify denials by reason code. |
| v3.4 | Save an approved request as a suggested rule and receive signed approval notifications. |
| v3.3 | Limit bind propagation and reject overlapping mount grants. |
| v3.2 | Review held requests and try per-profile owners. |
| v3.0 | Verify TLS connections and enforce exact host mount grants. |
| v2.4 | Restrict images by name, protect exec targets and check local Buildx builds. |
| v2.3 | Run pinned BuildKit frontends through the proxy. The project moved to the MIT license. |
| v2.2 | Restrict volume mounts and redact sensitive fields on reads. |
| v2.1 | Inspect native Podman writes and isolate resources by owner. |
| v2.0 | Pin signed-policy trust separately from the policy and inspect native Podman builds. |
| v1.7 | Inspect BuildKit sessions and gRPC calls. |
| v1.6 | Configure multiple listeners, change requests by policy and connect to Podman. |
| v1.5 | Limit namespace sharing and set a default upstream timeout. |
| v1.4 | Connect to remote daemons and switch to a backup if the primary fails. |
| v1.3 | Apply container privilege checks to Swarm services. |
| v1.2 | Probe daemon readiness and limit upstream request time. |
| v1.1 | Verify container image signatures. |
| v1.0 | Filter Docker requests by method and path with default-deny rules and Tecnativa compatibility. |

<hr>

<h2 align="center" id="star-history">Star History</h2>

<!-- Star History's generated snippet for CodesWhat/sockguard. A <picture>
     element, never an <img>: GitHub's theme toggle drives the media query. -->
<div align="center">
  <a href="https://www.star-history.com/?type=date&repos=CodesWhat%2Fsockguard">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=codeswhat/sockguard&type=date&legend=top-left&theme=dark">
      <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=codeswhat/sockguard&type=date&legend=top-left">
      <img alt="Star History chart for CodesWhat/sockguard" src="https://api.star-history.com/chart?repos=codeswhat/sockguard&type=date&legend=top-left" width="800">
    </picture>
  </a>
</div>

---

<div align="center">

<h2 align="center" id="built-with">Built With</h2>

[![Go 1.27](https://img.shields.io/badge/Go_1.27-00ADD8?logo=go&logoColor=fff)](https://go.dev/)
[![Sigstore](https://img.shields.io/badge/Sigstore-FFC107?logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxZW0iIGhlaWdodD0iMWVtIiB2aWV3Qm94PSIwIDAgMjQgMjQiPjxwYXRoIGZpbGw9IiMwMDAwMDAiIGQ9Im0xMCAxN2wtNC00bDEuNDEtMS40MUwxMCAxNC4xN2w2LjU5LTYuNTlMMTggOW0tNi04TDMgNXY2YzAgNS41NSAzLjg0IDEwLjc0IDkgMTJjNS4xNi0xLjI2IDktNi40NSA5LTEyVjV6Ii8%2BPC9zdmc%2B)](https://www.sigstore.dev/)
[![Chainguard](https://img.shields.io/badge/Chainguard-4A4A55?logo=chainguard&logoColor=fff)](https://www.chainguard.dev/chainguard-images)
[![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=fff)](https://www.docker.com/)
[![GoReleaser](https://img.shields.io/badge/GoReleaser-317FE0?logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxNiIgaGVpZ2h0PSIxNiIgZmlsbD0iI2ZmZmZmZiIgY2xhc3M9ImJpIGJpLXJvY2tldC10YWtlb2ZmLWZpbGwiIHZpZXdCb3g9IjAgMCAxNiAxNiI%2BCiAgPHBhdGggZD0iTTEyLjE3IDkuNTNjMi4zMDctMi41OTIgMy4yNzgtNC42ODQgMy42NDEtNi4yMTguMjEtLjg4Ny4yMTQtMS41OC4xNi0yLjA2NWEzLjYgMy42IDAgMCAwLS4xMDgtLjU2MyAyIDIgMCAwIDAtLjA3OC0uMjNWLjQ1M2MtLjA3My0uMTY0LS4xNjgtLjIzNC0uMzUyLS4yOTVhMiAyIDAgMCAwLS4xNi0uMDQ1IDQgNCAwIDAgMC0uNTctLjA5M2MtLjQ5LS4wNDQtMS4xOS0uMDMtMi4wOC4xODgtMS41MzYuMzc0LTMuNjE4IDEuMzQzLTYuMTYxIDMuNjA0bC0yLjQuMjM4aC0uMDA2YTIuNTUgMi41NSAwIDAgMC0xLjUyNC43MzRMLjE1IDcuMTdhLjUxMi41MTIgMCAwIDAgLjQzMy44NjhsMS44OTYtLjI3MWMuMjgtLjA0LjU5Mi4wMTMuOTU1LjEzMi4yMzIuMDc2LjQzNy4xNi42NTUuMjQ4bC4yMDMuMDgzYy4xOTYuODE2LjY2IDEuNTggMS4yNzUgMi4xOTUuNjEzLjYxNCAxLjM3NiAxLjA4IDIuMTkxIDEuMjc3bC4wODIuMjAyYy4wODkuMjE4LjE3My40MjQuMjQ5LjY1Ny4xMTguMzYzLjE3Mi42NzYuMTMyLjk1NmwtLjI3MSAxLjlhLjUxMi41MTIgMCAwIDAgLjg2Ny40MzNsMi4zODItMi4zODZjLjQxLS40MS42NjgtLjk0OS43MzItMS41MjZ6bS4xMS0zLjY5OWMtLjc5Ny44LTEuOTMuOTYxLTIuNTI4LjM2Mi0uNTk4LS42LS40MzYtMS43MzMuMzYxLTIuNTMyLjc5OC0uNzk5IDEuOTMtLjk2IDIuNTI4LS4zNjFzLjQzNyAxLjczMi0uMzYgMi41MzFaIi8%2BCiAgPHBhdGggZD0iTTUuMjA1IDEwLjc4N2E3LjYgNy42IDAgMCAwIDEuODA0IDEuMzUyYy0xLjExOCAxLjAwNy00LjkyOSAyLjAyOC01LjA1NCAxLjkwMy0uMTI2LS4xMjcuNzM3LTQuMTg5IDEuODM5LTUuMTguMzQ2LjY5LjgzNyAxLjM1IDEuNDExIDEuOTI1Ii8%2BCjwvc3ZnPg%3D%3D)](https://goreleaser.com/)
<br>
[![Next.js](https://img.shields.io/badge/Next.js-000000?logo=nextdotjs&logoColor=fff)](https://nextjs.org/)
[![Fumadocs](https://img.shields.io/badge/Fumadocs-000000?logo=nextdotjs&logoColor=fff)](https://fumadocs.dev/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-06B6D4?logo=tailwindcss&logoColor=fff)](https://tailwindcss.com/)
[![Turborepo](https://img.shields.io/badge/Turborepo-EF4444?logo=turborepo&logoColor=fff)](https://turbo.build/repo)
[![Biome](https://img.shields.io/badge/Biome_2-60a5fa?logo=biome&logoColor=fff)](https://biomejs.dev/)

[![Anthropic](https://img.shields.io/badge/Anthropic-CC785C?style=flat&logo=anthropic&logoColor=white)](https://claude.ai/)
[![OpenAI](https://img.shields.io/badge/OpenAI-10A37F?logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyByb2xlPSJpbWciIHZpZXdCb3g9IjAgMCAyNCAyNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48dGl0bGU%2BT3BlbkFJPC90aXRsZT48cGF0aCBmaWxsPSIjZmZmZmZmIiBkPSJNMjIuMjgxOSA5LjgyMTFhNS45ODQ3IDUuOTg0NyAwIDAgMC0uNTE1Ny00LjkxMDggNi4wNDYyIDYuMDQ2MiAwIDAgMC02LjUwOTgtMi45QTYuMDY1MSA2LjA2NTEgMCAwIDAgNC45ODA3IDQuMTgxOGE1Ljk4NDcgNS45ODQ3IDAgMCAwLTMuOTk3NyAyLjkgNi4wNDYyIDYuMDQ2MiAwIDAgMCAuNzQyNyA3LjA5NjYgNS45OCA1Ljk4IDAgMCAwIC41MTEgNC45MTA3IDYuMDUxIDYuMDUxIDAgMCAwIDYuNTE0NiAyLjkwMDFBNS45ODQ3IDUuOTg0NyAwIDAgMCAxMy4yNTk5IDI0YTYuMDU1NyA2LjA1NTcgMCAwIDAgNS43NzE4LTQuMjA1OCA1Ljk4OTQgNS45ODk0IDAgMCAwIDMuOTk3Ny0yLjkwMDEgNi4wNTU3IDYuMDU1NyAwIDAgMC0uNzQ3NS03LjA3Mjl6bS05LjAyMiAxMi42MDgxYTQuNDc1NSA0LjQ3NTUgMCAwIDEtMi44NzY0LTEuMDQwOGwuMTQxOS0uMDgwNCA0Ljc3ODMtMi43NTgyYS43OTQ4Ljc5NDggMCAwIDAgLjM5MjctLjY4MTN2LTYuNzM2OWwyLjAyIDEuMTY4NmEuMDcxLjA3MSAwIDAgMSAuMDM4LjA1MnY1LjU4MjZhNC41MDQgNC41MDQgMCAwIDEtNC40OTQ1IDQuNDk0NHptLTkuNjYwNy00LjEyNTRhNC40NzA4IDQuNDcwOCAwIDAgMS0uNTM0Ni0zLjAxMzdsLjE0Mi4wODUyIDQuNzgzIDIuNzU4MmEuNzcxMi43NzEyIDAgMCAwIC43ODA2IDBsNS44NDI4LTMuMzY4NXYyLjMzMjRhLjA4MDQuMDgwNCAwIDAgMS0uMDMzMi4wNjE1TDkuNzQgMTkuOTUwMmE0LjQ5OTIgNC40OTkyIDAgMCAxLTYuMTQwOC0xLjY0NjR6TTIuMzQwOCA3Ljg5NTZhNC40ODUgNC40ODUgMCAwIDEgMi4zNjU1LTEuOTcyOFYxMS42YS43NjY0Ljc2NjQgMCAwIDAgLjM4NzkuNjc2NWw1LjgxNDQgMy4zNTQzLTIuMDIwMSAxLjE2ODVhLjA3NTcuMDc1NyAwIDAgMS0uMDcxIDBsLTQuODMwMy0yLjc4NjVBNC41MDQgNC41MDQgMCAwIDEgMi4zNDA4IDcuODcyem0xNi41OTYzIDMuODU1OEwxMy4xMDM4IDguMzY0IDE1LjExOTIgNy4yYS4wNzU3LjA3NTcgMCAwIDEgLjA3MSAwbDQuODMwMyAyLjc5MTNhNC40OTQ0IDQuNDk0NCAwIDAgMS0uNjc2NSA4LjEwNDJ2LTUuNjc3MmEuNzkuNzkgMCAwIDAtLjQwNy0uNjY3em0yLjAxMDctMy4wMjMxbC0uMTQyLS4wODUyLTQuNzczNS0yLjc4MThhLjc3NTkuNzc1OSAwIDAgMC0uNzg1NCAwTDkuNDA5IDkuMjI5N1Y2Ljg5NzRhLjA2NjIuMDY2MiAwIDAgMSAuMDI4NC0uMDYxNWw0LjgzMDMtMi43ODY2YTQuNDk5MiA0LjQ5OTIgMCAwIDEgNi42ODAyIDQuNjZ6TTguMzA2NSAxMi44NjNsLTIuMDItMS4xNjM4YS4wODA0LjA4MDQgMCAwIDEtLjAzOC0uMDU2N1Y2LjA3NDJhNC40OTkyIDQuNDk5MiAwIDAgMSA3LjM3NTctMy40NTM3bC0uMTQyLjA4MDVMOC43MDQgNS40NTlhLjc5NDguNzk0OCAwIDAgMC0uMzkyNy42ODEzem0xLjA5NzYtMi4zNjU0bDIuNjAyLTEuNDk5OCAyLjYwNjkgMS40OTk4djIuOTk5NGwtMi41OTc0IDEuNDk5Ny0yLjYwNjctMS40OTk3WiIvPjwvc3ZnPg%3D%3D)](https://openai.com)

[![SemVer](https://img.shields.io/badge/semver-2.0.0-blue)](https://semver.org/)
[![Conventional Commits](https://img.shields.io/badge/commits-conventional-fe5196?logo=conventionalcommits&logoColor=fff)](https://www.conventionalcommits.org/)
[![Keep a Changelog](https://img.shields.io/badge/changelog-Keep%20a%20Changelog-E05735)](https://keepachangelog.com/)

<h2 align="center" id="community-support">Community & Support</h2>

Real-time chat and early support: **[CodesWhat Discord](https://discord.gg/mWHCPJRzSx)**

Bugs and concrete feature requests go to **[GitHub Issues](https://github.com/CodesWhat/sockguard/issues)**; open-ended questions, ideas, and show-and-tell go to **[GitHub Discussions](https://github.com/CodesWhat/sockguard/discussions)**; real-time chat happens on the **[CodesWhat Discord](https://discord.gg/mWHCPJRzSx)**.

Start with [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and use [SECURITY.md](SECURITY.md) for private vulnerability disclosure.

For local fuzz triage, run `scripts/local-fuzz.sh --suite ci --fuzztime 2m`. Use `--suite ultra` for every fuzzer, `--timeout` to set the Go watchdog explicitly, and `--docker --platform linux/amd64` when you want closer GitHub Actions parity.

Every release image on GHCR, Docker Hub and Quay.io is cosign-signed via GitHub Actions OIDC. Before running a sockguard image in production, verify it with the canonical invocation in the [image verification guide](https://getsockguard.com/docs/verification).

<h2 align="center" id="codeswhat-ecosystem">CodesWhat Ecosystem</h2>

<table>
  <tr><th>Tool</th><th>Role</th></tr>
  <tr><td><a href="https://github.com/CodesWhat/drydock"><b>drydock</b></a></td><td>Container update monitoring with a web UI and notification engine</td></tr>
  <tr><td><a href="https://github.com/CodesWhat/portwing"><b>portwing</b></a></td><td>Remote Docker agent with secure socket-level access from Drydock or standalone</td></tr>
  <tr><td><b>sockguard</b></td><td>Docker socket proxy: a default-deny allowlist filter protecting the socket</td></tr>
</table>

These three tools are designed to layer: sockguard filters the socket, portwing exposes it remotely, and drydock monitors and acts on container state.

See [portwing's COMPATIBILITY.md](https://github.com/CodesWhat/portwing/blob/main/COMPATIBILITY.md) for the full compatibility matrix across all three tools.

---

**[MIT License](LICENSE)**

[small, sharp tools from one developer and a lot of agents](https://codeswhat.com)

<a href="https://github.com/CodesWhat">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/codeswhat-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/codeswhat-logo-original.svg" />
    <img src=".github/assets/codeswhat-logo-original.svg" alt="CodesWhat" height="28">
  </picture>
</a>

<a href="#sockguard">Back to top</a>

</div>
