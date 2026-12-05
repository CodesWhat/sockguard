# Jenkins inbound agent conformance

Run the Jenkins Docker plugin through the Jenkins preset on a disposable Linux Docker engine. The workflow builds a pinned controller with the Docker plugin, schedules a freestyle job on a real inbound agent, and verifies that Jenkins creates, starts, and removes the agent through Sockguard. It also checks that an unrelated Swarm request returns 403.

The script uses a private Docker network with no published ports. The network carries the preset owner label so agent containers can join it. The controller and agent receive no host socket mount. The test uses the preset from this checkout and defaults to the published Sockguard v3.0.0 image.

The GitHub Actions job is **Quality: Jenkins Conformance**. To run on an isolated Docker testbed with Bash, Docker, jq and OpenSSL, run `scripts/jenkins-conformance/run.sh` against that engine.

For a candidate check, set `SOCKGUARD_IMAGE` to the published GHCR image reference with its digest. In a manual Actions run, use the `sockguard_image` input.
