# Woodpecker Docker backend conformance

The **Quality: Woodpecker Conformance** workflow runs a two-step pipeline through the published Woodpecker CLI v3.21.0. It uses the Docker backend shared by the agent. The second step reads the first step's file from the workflow volume. The check verifies the backend's Docker lifecycle and log calls through Sockguard, cleanup, and a denied image-list request.

This covers the backend, including its per-workflow volume and bridge network. Forge authentication, webhook delivery and agent scheduling are outside the test. It builds Sockguard from the checkout and changes the preset owner name to isolate the test resources. Set `SOCKGUARD_IMAGE` to test a published candidate instead.

To run it manually, point Docker at an isolated Linux test engine and run `scripts/woodpecker-conformance/run.sh` with Bash, jq and OpenSSL installed.
