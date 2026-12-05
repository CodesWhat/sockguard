# Komodo monitoring conformance

Runs Komodo Core and Periphery 2.3.4 with MongoDB 8.0 and defaults to Sockguard 3.0.0. Periphery uses the proxy over a private Docker network and has no Docker socket mount. The test logs in to Core, waits for its authenticated container inventory to include a unique marker, then checks that Sockguard rejects an unrelated Swarm read. Both outcomes must appear in Sockguard's access log.

The script uses the checked-in `app/configs/komodo.yaml` policy and prints the image digests and normalized route evidence. It exercises the monitoring preset's container list. Logs, stats and the deploy variant need separate tests.

`Quality: Komodo Conformance` runs when a pull request changes the harness or monitoring preset, and supports manual dispatch after the workflow lands on the default branch. To run it manually against the configured test engine, use `scripts/komodo-conformance/run.sh` from the checkout. It needs Docker, curl's published container image, OpenSSL and jq. No ports are published, and each run removes its own containers, volumes and network on exit.

For a candidate check, set `SOCKGUARD_IMAGE` to the published GHCR image reference with its digest. In a manual Actions run, use the `sockguard_image` input.
