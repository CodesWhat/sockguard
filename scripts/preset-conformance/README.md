# Live preset conformance

The `Quality: Preset Conformance` workflow tests five published consumers with the checked-out Compose example policies on disposable Docker engines.

| Preset | Workflow | Denied request |
|---|---|---|
| Uptime Kuma | Configure its Docker host and receive an UP heartbeat for a Docker Container monitor | Image list |
| Beszel | Request live CPU and memory stats through the agent's SSH interface | Network list |
| Arcane | Find a test container in the local agent's inventory | Swarm status |
| Dockge | Deploy and remove an owner-labeled Compose stack through its Socket.IO interface | Swarm status |
| Autoheal | Restart the labeled unhealthy container over the shared Unix socket and leave the unhealthy control running | Stop container |

After the workflow reaches the default branch, dispatch it on the branch owning the candidate to test a published build. Set `sockguard_image` to the candidate's GHCR tag or digest. An omitted input uses Sockguard 3.0.0.

For a disposable Linux Docker engine, run `scripts/preset-conformance/run.sh PRESET` with Bash, OpenSSL, OpenSSH and jq installed. Set `SOCKGUARD_IMAGE` to run against another published Sockguard image. The script uses unique Docker resource names and cleans them up at exit.
