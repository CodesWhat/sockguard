# Releasing sockguard

## Maintenance releases

Use the supported versions table in [SECURITY.md](SECURITY.md) to identify older lines eligible for security fixes. Keep each line's release changes on `maintenance/X.Y.x`, with reviewed PRs and exact-SHA branch CI. The release cutter and publisher verify that the matching line is older than the first supported line in the default branch's `SECURITY.md` and is still marked supported there. A retired or mismatched line fails before publication. Protect the maintenance branch with the normal review and required-check rules before its first cut. Update its own release metadata and Renovate target for each patch, and supply an explicit `release_tag` to the cutter.

Maintenance releases publish their versioned assets, Go module, chart digest and full and minor image tags. They advance the floating major image tag only when the default branch's `SECURITY.md` records no newer minor line in that major, including retired lines. This lets a 2.4 patch update `:2` after v3 ships without allowing a 2.4 patch to roll `:2` back from a recorded 2.5 line. Maintenance releases do not replace Docker `latest` or GitHub's latest release; maintenance users pin the versioned binary or image. The chart pin still runs after successful maintenance artifact verification. It opens a chart-pin PR instead of pushing to the protected maintenance branch, the same as development-line pins. The existing release credential creates that PR so normal CI is triggered; review and merge it with the usual approvals. A rerun reuses an identical pin branch and open PR, and refuses to overwrite a different tree. Prereleases never move latest channels.

## Before tagging

1. **Clean tree on the release source branch**

   Use the active `dev/vX.Y` branch, or a `maintenance/X.Y.x` branch, for a prerelease. Use `main` for the current stable line. An older supported line uses its exact `maintenance/X.Y.x` branch head.

   ```bash
   git status            # must be clean
   git log --oneline -3  # confirm HEAD is what you intend to tag
   ```

2. **Go checks**

   ```bash
   cd app
   go test ./...
   golangci-lint run
   ```

3. **Vulnerability scan** — zero reachable vulnerabilities required before tagging

   ```bash
   # Install once: go install golang.org/x/vuln/cmd/govulncheck@latest
   cd app && govulncheck ./...
   ```

4. **Pre-GA tri-tool conformance gate** (minor/major GA promotions only — e.g. cutting v1.6.0 stable off an already-soaked `-rc.N`; skip for patch releases that don't touch the tri-tool surface) — #150's published Sockguard + Portwing + drydock conformance matrix does not run on every PR (see `.github/workflows/quality-tri-tool-conformance.yml`'s header for why), so it has to be run deliberately before promoting a candidate to GA:

   - Go to **Actions → Quality: Tri-Tool Conformance → Run workflow**
   - Set `sockguard_image` to the release-candidate image (e.g. `ghcr.io/codeswhat/sockguard:1.6.0-rc.11`) — never leave it empty when gating a specific candidate; an empty input resolves `current-standard`/`current-edge` to whatever stable version is already tagged and published (`legacy-floor` stays pinned to the audited floor `codeswhat/sockguard:1.5.1`), same as a scheduled run — still not the candidate you're trying to gate
   - Require all three matrix rows (`current-standard`, `current-edge`, `legacy-floor`) green before proceeding; the `summary` job's aggregated `$GITHUB_STEP_SUMMARY` and each row's `conformance-<row>.json` artifact have the per-assertion detail if anything fails

5. **Update CHANGELOG.md**

   - Rename `## [Unreleased]` to a dated version heading such as `## [3.2.0-rc.1] - 2026-12-05`. The Git tag for that heading is `v3.2.0-rc.1`.
   - Add a fresh empty `## [Unreleased]` block above it
   - The release workflow (`release-cut.yml`) validates that a non-empty CHANGELOG entry exists for the tag before pushing it; the build will fail if this step is skipped

6. **Sync release metadata** — sockguard does not hardcode its binary version in source. The binary's `sockguard version` output is injected at build time via goreleaser ldflags:

   ```text
   -X github.com/codeswhat/sockguard/v3/app/internal/version.Version={{.Version}}
   -X github.com/codeswhat/sockguard/v3/app/internal/version.Commit={{.FullCommit}}
   -X github.com/codeswhat/sockguard/v3/app/internal/version.BuildDate={{.CommitDate}}
   ```

   These linker examples match the v3 development module. Use `/v2` on v2 source branches. Snapshot dry-runs on `dev/v3.6` use `3.6.0-dev`. Tagged builds inject the exact release version. Update the snapshot label when preparing the next release line.

   On v2.4 and later, `BuildDate` is the UTC source commit date, and builds use `-trimpath` and `-buildvcs=false`. Follow the target branch's `app/.goreleaser.yaml`: older v2.2/v2.3 branches retain their existing build-date settings. The [reproduction procedure](docs/content/docs/verification.mdx#reproducible-go-binaries) applies to the v2.4 binary contract, not retroactively to older artifacts.

   The release-facing files still need explicit updates in the same PR:

   - `website/src/lib/site-config.ts` — current stable version shown by the site
   - `website/src/lib/site-content.ts` and `README.md` — roadmap/current-release copy
   - `chart/sockguard/Chart.yaml` and `chart/sockguard/values.yaml` — lockstep chart/application versions plus the two-stage image digest state (see [Helm chart](#helm-chart) below)
   - `examples/compose/**` — the `codeswhat/sockguard:<version>` default in each compose file; `scripts/release-metadata.test.mjs` fails when one lags the site version
   - `docs/content/docs/roadmap.mdx` — served on the docs site; it went stale for a full release line because it wasn't on this list
   - `SECURITY.md` — the supported-versions table: the line being cut goes on top marked supported, and every line already marked supported stays supported unless a release decision explicitly retires it. Retiring a line is a deliberate change recorded in the CHANGELOG and the docs roadmap; a retired line keeps its row, marked `:x:`, because `scripts/verify-maintenance-line.mjs` reads every row (supported or not) to find newer lines before it moves a floating major tag. The docs roadmap promises the v3.0 line keeps receiving security fixes. It went stale twice in three days (#421, #431) because nothing in this procedure named it.
   - `renovate.json` — `baseBranchPatterns` names the dev branch of the line being cut (`dev/vX.Y` for `vX.Y.0`, the maintenance branch for a maintenance cut). `release-cut.yml` asserts this before creating the tag, so a stale value fails the cut; the v2.2.0 dispatch failed exactly there because this step did not name the file.

   `scripts/release-metadata.test.mjs` enforces that the website version, website roadmap, docs roadmap, Helm chart/application versions, README latest-stable banner, and CHANGELOG release heading all agree with each other. It never reads the tag itself, so it stays green even if all of those files are stale relative to what's actually being tagged. `scripts/verify-tag-release-metadata.mjs` closes that gap by comparing the tag against `go.mod`, `website/src/lib/site-config.ts`, `chart/sockguard/Chart.yaml`, `chart/sockguard/values.yaml`, `SECURITY.md`, and the CHANGELOG heading directly, and runs as a gate in both `release-cut.yml` (before the tag is pushed) and `release-from-tag.yml` (right after the tag-format assertion, before any artifact builds) — so skipping this step now hard-fails the cut instead of shipping a mislabeled release the way v1.7.1 did (#304). For a stable tag it requires exact agreement across all five surfaces, including an empty prepublication Helm image pin and a `SECURITY.md` supported-versions table whose first row is the tag's own `X.Y.x` line marked `:white_check_mark:`; both stable and prerelease tags must match the Go module major (no suffix for v0/v1, `/vN` for v2 and later). For a prerelease tag (`vX.Y.Z-rc.N`) it requires the CHANGELOG heading, since the website, chart, and SECURITY.md correctly still show the current stable version while an rc soaks.

7. **Lefthook pre-push** — runs automatically on `git push`. Local pushes scope Go tests and fuzz smoke to the changed packages and run the goreleaser snapshot only when release config changed (`SOCKGUARD_PREPUSH_FULL=1` runs everything); CI still runs the full race suite and 96% floor. Sequence: clean-tree → goreleaser snapshot → go-lint → go-test → go-fuzz smoke → lockfile-dedupe → knip → biome → ts-test → build → zizmor. The push is blocked if any step fails. Branch CI independently runs the same GoReleaser snapshot.

---

## Cutting the tag

**Preferred path: use the `release-cut` workflow.**

Go to **Actions → Release: Cut** → **Run workflow** and select the branch that owns the tag. Dispatch prerelease tags from `dev/vX.Y` or `maintenance/X.Y.x`; dispatch current stable tags from `main` and older supported patches from their matching maintenance branch. The workflow rejects a prerelease dispatched from `main` or a mismatched branch, and rejects a stable release outside `main` or its supported maintenance line before creating a tag.

The workflow:

- Polls until `ci-verify.yml` has a successful push run on the selected branch's HEAD
- Computes the next **stable** semver from conventional-commit history — **or**, if you supply the optional `release_tag` input (e.g. `v1.4.0-rc.1`), cuts that exact tag instead. This is how prereleases / rc's are cut: the auto-computer only emits stable versions.
- Validates the CHANGELOG entry is non-empty for the tag
- Creates and pushes an annotated tag using the repo bot identity

This automatically triggers `release-from-tag.yml`.

> Tags are **not** GPG-signed — the bot pushes a plain annotated tag (`git tag -a`). Release provenance comes from cosign keyless signing of the image plus SLSA Build L2 attestation in `release-from-tag.yml`, not from a git-tag signature. `v*` tags are protected against deletion and rewrite by a repo tag ruleset, so the signature of record for a release is the Cosign signatures and SLSA Build L2 attestations, not the tag itself.

**Manual path** (fallback if you can't use the workflow):

```bash
git tag -a v<version> -m "v<version>"
git push origin v<version>
```

Swap `-a` for `-s` if you want to GPG-sign locally, but signing is optional and not enforced anywhere. The `release-from-tag.yml` workflow fires on any `v*` tag push and gates the release on a green `ci-verify` run for the tag SHA.

Release Cut rechecks the remote branch immediately before tagging. If it moved during the CI wait, rerun Release Cut from the new head. The tag-triggered publisher independently resolves the branch that owns the release line. A current stable tag must equal the default branch's exact HEAD after promotion through `main`. An older stable tag must equal the matching maintenance branch's exact HEAD and pass the default branch support-policy check. A prerelease must equal the matching development or maintenance head; maintenance prereleases also need a supported older line. All paths require successful branch CI on that exact SHA.

---

## After tagging

`release-from-tag.yml` runs these jobs in order:

1. **verify-ci** — confirms the tag is the exact HEAD of its protected stable, development, or maintenance branch and that `ci-verify.yml` passed on the tag SHA; fails the release otherwise
2. **changelog** — extracts the CHANGELOG entry for the tag into release notes
3. **goreleaser** — builds Linux `amd64` + `arm64` + `riscv64` and Darwin `amd64` + `arm64` binaries, archives, checksums, and a CycloneDX SBOM per archive (via syft); cosign-signs `checksums.txt` and each archive into a sigstore bundle (`.sigstore.json`); attaches them to a draft GitHub release; reads the published body back and compares it to the extracted CHANGELOG entry
4. **release** — builds and pushes the multi-arch Docker image, then:
   - Signs the image with cosign (keyless, via GitHub OIDC)
   - Verifies the cosign signature in the same job
   - Signs the release tarball with cosign (blob signing) into a sigstore bundle (`.sigstore.json`); see `docs/content/docs/verification.mdx`
   - Attests SLSA Build L2 provenance and persists the GHCR image's linked artifact metadata (public repo only; activates automatically when the repo is public)
   - Attaches the source tarball, checksum, bundle and provenance to the same draft
5. **publish-release** — checks that the draft carries exactly the expected assets, publishes it, sets "latest" for a stable tag from the default branch unless a newer release already has it, and reads it back. When the repo variable `IMMUTABLE_RELEASES` is `true` it also requires the release to be immutable; set that variable when you turn the repository setting on
6. **verify-published** — QA-6 end-to-end gate: pulls each published image tag (ghcr, docker.io, quay.io) and the release tarball + signature assets, then runs the *exact* `cosign verify` / `cosign verify-blob` commands published in `docs/content/docs/verification.mdx`. Catches drift between the operator-facing docs and the actual pipeline.

**Verify the release:**

- GitHub Actions: `release-from-tag.yml` run is green
- GitHub release notes match the tagged CHANGELOG entry
- GHCR image exists: `ghcr.io/codeswhat/sockguard:<version>`
- Docker Hub mirror updated: `docker.io/codeswhat/sockguard:<version>`
- Quay.io mirror updated: `quay.io/codeswhat/sockguard:<version>`
- Cosign verify — see `docs/content/docs/verification.mdx` for the canonical invocation

### Stable patch plus active release-candidate line

When a fix applies to the current stable release while a later release candidate is active, use two tracks instead of tagging the RC branch first:

1. Land and tag the stable patch from `main`; wait for `release-from-tag.yml` and its published-artifact verification to pass.
2. Merge the stable tag commit forward into the active development branch. Resolve CHANGELOG, site version, roadmap, and chart metadata deliberately — do not drop the stable release history during conflict resolution.
3. Add an exact prerelease CHANGELOG heading, run the full gates again, and cut the next RC with the explicit `release_tag` workflow input.
4. Keep the next minor milestone marked as a prerelease until the final candidate passes its four-hour soak and TLS scan on the exact tagged source. Complete the required conformance checks against the published candidate image before promoting to stable. If a behavior fix requires a new candidate, repeat these checks on the new candidate.

---

## Helm chart

The chart is in `chart/sockguard/`. From v3.0.0 the `publish-chart` job in `release-from-tag.yml` publishes it (see [Publishing the chart](#publishing-the-chart)); earlier tags published no chart. Keep `version` and `appVersion` equal to the stable release version. This is a release contract, not an independently versioned chart line.

The image pin uses a two-stage flow because the immutable image digest does not exist until after the release is published:

1. Before tagging, set both fields in `chart/sockguard/Chart.yaml` to the release version without the leading `v`. Before tagging, leave `image.tag` empty so the chart falls back to `appVersion`.
2. Cut and verify the stable release from `main`. The tagged chart selects the versioned release tag and never falls back to `latest`; the postpublication digest pin supplies immutability on the active development branch.
3. After the release images are live, resolve the new multi-arch manifest-list digest with `docker buildx imagetools inspect codeswhat/sockguard:<appVersion>`. Use the top-level `Digest:` field, not a per-platform digest.
4. After the release images are live, pin `image.tag` to `<appVersion>@sha256:<digest>`. The `release-from-tag.yml` `pin-chart-digest` job runs on every stable tag: it resolves the GHCR manifest-list digest, refuses a digest different from the one it published, reads the target branch from the tagged `renovate.json`, writes the pin with `scripts/pin-chart-image-digest.mjs`, re-runs the release metadata test, and records `chore(chart): pin the <version> image to its multi-arch digest`. Every pin uses `chore/chart-pin-<version>` and a PR, opened with the release credential so CI runs on it: development-line pins target the active development branch and maintenance pins target the matching `maintenance/X.Y.x` branch. Merge the pin PR after the GA with the usual approvals. Neither path pushes straight to a protected branch or touches `main`, and an existing matching pin is a logged no-op.

After every stable GA, sync `main` into the development branch (the main-to-dev PR) before the pin can land. A stable release's `Chart.yaml` metadata only reaches `main` at the cut, so until the sync merges the development branch still declares the previous `appVersion`, and the pin job fails on purpose (only when the branch is behind; a branch already past the release is a notice, not a failure) rather than reporting a pin that never landed (v3.5.5 and v3.5.6 did exactly that). Merge the sync, then rerun the failed `Release: Pin Chart Image Digest` job. No other job depends on it, so the failure reds nothing else in the release.

For a failed development-line pin, start from the development branch, create or check out its `chore/chart-pin-<version>` branch, and read the chart's current `appVersion`. If it still matches the release, run `node scripts/pin-chart-image-digest.mjs --version <version> --digest <digest>` using step 3's verified digest, then open or update the PR against the development branch. If the development branch's `appVersion` is older than the released version, the job writes nothing and fails with an `::error::` annotation and a "PIN NOT WRITTEN" job summary entry. If it is newer (development already on, say, `3.5.7-rc.1` when 3.5.6 publishes), the job writes nothing, stays green, and leaves a `::notice::` and a summary line, because a sync would not change that and there is nothing to pin. Before pinning that newer chart manually, resolve and verify the multi-arch manifest-list digest for its current `appVersion` as in step 3, then pass that version and its matching digest to the pin command. If the current image has not been published, defer the pin until publication; leave `image.tag` empty so the chart uses `appVersion`.

For a failed maintenance pin, start from the matching `maintenance/X.Y.x` branch, create or check out its `chore/chart-pin-<version>` branch, and run the same pin command with the maintenance release version and verified digest. Open or update the PR against that maintenance branch, then follow normal checks and review. Do not write a maintenance release's digest onto the development branch or push directly to the protected maintenance branch.

The test accepts only an empty prepublication image tag or `<appVersion>@sha256:<digest>` with 64 lowercase hexadecimal characters. Do not advance `main` past the release tag solely for this follow-up; the next release metadata PR clears the pin before its tag is cut.

### Publishing the chart

The `publish-chart` job pushes the chart to `oci://ghcr.io/codeswhat/charts/sockguard` for a stable tag cut from the default branch. It uses the same gate as the global `latest` tag (`verify-ci`'s `latest` output), so prereleases and `maintenance/X.Y.x` tags publish nothing and an older patch can never move the chart channel.

Chart publishing is isolated from the image release. No other job needs `publish-chart`: `verify-published` (QA-6) and `pin-chart-digest` run whether or not the chart publishes, so a chart failure never skips or reddens the image and tarball checks or the pin. The chart's own checks are the `publish-chart` and `verify-chart` jobs.

1. It waits for the `release` and `publish-release` jobs, then re-resolves the image's multi-arch manifest-list digest from GHCR and refuses any digest the release job did not publish.
2. The tagged tree still has the prepublication empty `image.tag`, because `pin-chart-digest` writes the pin to the development branch only after verification. `publish-chart` applies the same `scripts/pin-chart-image-digest.mjs` pin to its own throwaway checkout (nothing is committed), runs `helm lint` and `helm package`, then `scripts/assert-chart-release.mjs` reads Chart.yaml and values back out of the package and requires chart `version` == `appVersion` == the tag, and `image.tag` == `<version>@<digest>`.
3. `scripts/ci/chart-oci.sh push` never overwrites a version. It treats only a definite "not found" as absent and fails on anything else (auth, rate limit, network). Between `helm push` attempts it looks for the version again, so a push that errored after landing is adopted, not repeated. It reads the registry digest from helm's `Digest:` line.
4. `chart-oci.sh verify-contents` requires `CHART_PACKAGE` to point to this run's locally built package. It pulls the published version and compares every regular file path and its contents with that package, ignoring archive timestamps and compression metadata. Extra, missing, changed, duplicate or linked files fail before signing. It then runs `assert-chart-release.mjs` on the pulled chart to check the tag and image digest, whether this run pushed it or found it already there.
5. It checks, through the packages API, that the package is public and linked to `CodesWhat/sockguard` (the `org.opencontainers.image.source` annotation helm sets from `Chart.yaml`'s `sources` is what links it), and fails with the settings URL if not.
6. It signs the digest with cosign keyless (same workflow identity as the image) and verifies the signature. If the version already existed and its signature already verifies, it signs nothing.
7. The `verify-chart` job runs the documented `cosign verify` against the chart through `scripts/verify-published-release.sh --chart-only`.

`.github/workflows/chart-publish-rehearsal.yml` rehearses steps 2 to 4 on every pull request that touches the chart, the release workflow or these scripts: it pushes to a `registry:2` service container through the same `chart-oci.sh`. It is path-filtered and is not a required check.

Helm is installed from a version-pinned tarball whose SHA-256 is checked in the workflow (`HELM_VERSION` and `HELM_SHA256` in both the release job and the rehearsal; a test keeps them equal); bump both together. Only this job and `release` hold `packages: write`.

#### No chart from a maintenance branch

`publish-chart` runs only when the tag's commit is the default branch HEAD (`verify-ci`'s `latest` output). A stable tag cut from `maintenance/X.Y.x` releases everything else, and `publish-chart` and `verify-chart` show as skipped. That's expected.

If `main` moves past a stable tag before the release workflow checks it, `verify-ci` fails and nothing is released. Cut a new patch from the new HEAD.

Don't publish a chart by hand. A signature made outside the workflow doesn't carry its identity, so the documented `cosign verify` fails for users.

#### First publish: package visibility

A new GHCR package is created private and unlinked, and nothing in the push can change that. On the first chart publish, `publish-chart` fails at "Check the package is public and linked to the repository" with the exact settings URL. In `https://github.com/orgs/CodesWhat/packages/container/charts%2Fsockguard/settings`, set visibility to Public and connect the repository `CodesWhat/sockguard`, then rerun the failed job. If the packages API refuses the workflow token, the same step fails with the same instructions. Later releases reuse the package and only re-check it.

#### Recovering a failed `publish-chart`

Rerunning the job is safe. An existing version is never overwritten:

- Pushed but visibility check failed: fix the settings above and rerun. The rerun adopts the pushed version, re-checks its contents and signs it.
- Pushed but unsigned (job died before or during signing): rerun. It checks the contents of the existing version, signs that digest and verifies it.
- Already signed and verifying: rerun succeeds without signing again.
- Existing version whose file contents differ from the locally built package or whose tag/image pin is wrong: the rerun fails. Delete that one package version in GitHub, then rerun.

---

## Recovering a partially published release

The release stays a draft until the `publish-release` job publishes it, so a failure before that leaves nothing public to repair. The tag and a draft with some assets can exist while others are missing. Don't delete the release or move the tag.

While it's a draft:

1. Open the failed `release-from-tag` run and find the job that failed.
2. Rerun it with "Re-run failed jobs", not "Re-run all jobs". If a newer release has shipped since, the build jobs refuse, because they would move the `latest`, major and minor image tags back. That check covers only tags cut from the default branch. Don't rerun a `maintenance/X.Y.x` patch once a newer patch on its line, or a newer minor of the same major, has shipped: it can move the minor or major image tag back. A rerun replays the original tag commit, so it publishes the same source. A rerun of `goreleaser` deletes the leftover draft and makes a new one (`release.replace_existing_draft: true`), and the `release` job replaces its own assets.
3. If `publish-release` refuses the asset list, its log names what's missing or unexpected. Fix that, then rerun it.
4. If reruns can't recover it, leave the draft unpublished and ship a new patch release. If that patch takes back a name the failed release added, the contract check still counts the failed tag as released: add `removed <line> -- <version> was never published` to `app/contract/vN.txt`. Don't build or sign assets by hand: a bundle signed outside the workflow doesn't carry its identity, so verification fails.

After publication:

- The `goreleaser` and `release` jobs refuse to run again, so nothing replaces archives whose digests users may already have verified. Rerun only the later jobs that failed, using "Re-run failed jobs". Rerunning `publish-release` alone is safe: it doesn't edit a published release.
- With immutable releases on, a published release can't be repaired: its assets and tag are locked. Ship a new patch release.

Run `scripts/verify-published-release.sh --tag <tag>` before announcing a recovered release.

---

## If something goes wrong

Do not delete the bad release or the tag — that breaks `go install` version pinning and any existing image digests. Instead:

1. Revert the merge commit that introduced the bug: `git revert <merge-sha>`
2. Tag a patch release following the normal process
3. Edit the bad release on GitHub: prepend a warning to the release notes and link to the patched version (e.g. *"⚠️ This release contains a known issue — upgrade to v<patch>."*)
