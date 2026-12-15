#!/usr/bin/env bash
#
# verify-published-release.sh — QA-6 end-to-end signature verification.
#
# Runs the *exact* documented `cosign verify` and `cosign verify-blob`
# invocations from docs/content/docs/verification.mdx against the
# just-published artifacts: the multi-registry container image (ghcr,
# docker.io, quay.io) and the signed release tarball uploaded to the
# GitHub release page. The release workflow already verifies signatures
# inline using internal pipeline outputs; this is the *downstream* twin
# that exercises the published surface — pulling the tag the way a real
# operator would and following the published docs verbatim.
#
# The threat this gates is documentation drift: someone updates the
# release pipeline and forgets to update verification.mdx (or vice
# versa). A green run here means the docs you ship are the commands
# that actually verify the release.
#
# Usage:
#   scripts/verify-published-release.sh [--dry-run] --tag <vX.Y.Z>
#
# --chart also verifies the Helm chart OCI artifact that publish-chart pushed
# (stable tags from the default branch only).
# --chart-only verifies just that chart and nothing else; the verify-chart job
# uses it so a chart problem stays out of the image/tarball QA-6 job.
#
# --dry-run prints the resolved plan (registries, identity regex,
# issuer, tarball download path) and exits 0 without contacting any
# registry or GitHub release. The test seam
# scripts/verify-published-release.test.mjs uses this to assert the
# option surface stays stable.

set -euo pipefail

DRY_RUN=0
VERIFY_CHART=0
CHART_ONLY=0
RELEASE_TAG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --chart)
      VERIFY_CHART=1
      shift
      ;;
    --chart-only)
      VERIFY_CHART=1
      CHART_ONLY=1
      shift
      ;;
    --tag)
      RELEASE_TAG="${2:-}"
      shift 2
      ;;
    --tag=*)
      RELEASE_TAG="${1#--tag=}"
      shift
      ;;
    -h | --help)
      sed -n '1,30p' "$0"
      exit 0
      ;;
    *)
      echo "verify-published-release.sh: unknown flag $1" >&2
      exit 2
      ;;
  esac
done

REPO="${GITHUB_REPOSITORY:-CodesWhat/sockguard}"
# Lowercase the org/repo for the ghcr image path — GHCR rejects mixed case.
REPO_LOWER="$(printf '%s' "${REPO}" | tr '[:upper:]' '[:lower:]')"

if [ -z "${RELEASE_TAG}" ]; then
  echo "verify-published-release.sh: --tag <vX.Y.Z[-pre]> is required" >&2
  exit 2
fi

# These two strings are the contract with docs/content/docs/verification.mdx.
# If they drift, the docs lie. The QA-6 job is here to catch that.
IDENTITY_REGEX="^https://github.com/${REPO}/.github/workflows/release-from-tag.yml@refs/tags/.+\$"
ISSUER="https://token.actions.githubusercontent.com"

# Registry tags follow the docker/metadata-action output in release-from-tag.yml.
# Stable tags (no -prerelease suffix) also get :latest, :major, :major.minor;
# we verify the full semver tag here — that's the one operators are pinning,
# and it's the one the verify-blob / docs flow shows.
IMAGE_TAGS=(
  "ghcr.io/${REPO_LOWER}:${RELEASE_TAG#v}"
  "docker.io/codeswhat/sockguard:${RELEASE_TAG#v}"
  "quay.io/codeswhat/sockguard:${RELEASE_TAG#v}"
)

# The Helm chart is an OCI artifact under the owner's charts namespace,
# versioned like the release. The chart's version equals the tag version.
CHART_REF="ghcr.io/${REPO_LOWER%%/*}/charts/sockguard:${RELEASE_TAG#v}"

# Release-asset filenames produced by the goreleaser + tarball signing
# steps in release-from-tag.yml. v2 uses the sigstore bundle format only.
RELEASE_ARTIFACT="sockguard-${RELEASE_TAG}.tar.gz"

# The per-platform archive is a DIFFERENT artifact from the one above:
# `sockguard-v1.7.1.tar.gz` is the git-archive source snapshot, while
# `sockguard_1.7.1_linux_amd64.tar.gz` is a compiled GoReleaser build. Both
# are cosign-signed, and the near-identical names are exactly why the docs
# call the distinction out -- so QA-6 checks a real one of each rather than
# assuming the source tarball speaks for the binaries.
#
# linux/amd64 stands in for all four archives: they're signed by one
# goreleaser `signs:` block in a single job, so a config or identity problem
# fails all of them together. Downloading all four to prove that would cost
# four more asset pulls per release for no additional signal.
BINARY_ARCHIVE="sockguard_${RELEASE_TAG#v}_linux_amd64.tar.gz"
CHECKSUMS_FILE="checksums.txt"

RELEASE_ASSETS=(
  "${RELEASE_ARTIFACT}"
  "${RELEASE_ARTIFACT}.sigstore.json"
  "${BINARY_ARCHIVE}"
  "${BINARY_ARCHIVE}.sigstore.json"
  "${CHECKSUMS_FILE}"
  "${CHECKSUMS_FILE}.sigstore.json"
)

if [ "${DRY_RUN}" -eq 1 ]; then
  cat <<EOF
verify-published-release.sh dry-run plan:
  release tag:        ${RELEASE_TAG}
  repo:               ${REPO}
  identity regex:     ${IDENTITY_REGEX}
  issuer:             ${ISSUER}
  chart only:         $([ "${CHART_ONLY}" -eq 1 ] && echo "yes (image tags and release assets below are skipped)" || echo no)
  image tags to verify:
$(printf '    - %s\n' "${IMAGE_TAGS[@]}")
  helm chart to verify (only with --chart or --chart-only):
    - ${CHART_REF}
  release assets to download + verify:
$(printf '    - %s\n' "${RELEASE_ASSETS[@]}")
  cosign image command (per tag):
    cosign verify \\
      --certificate-identity-regexp '${IDENTITY_REGEX}' \\
      --certificate-oidc-issuer '${ISSUER}' \\
      <image>
  cosign chart command (--chart or --chart-only):
    cosign verify \\
      --certificate-identity-regexp '${IDENTITY_REGEX}' \\
      --certificate-oidc-issuer '${ISSUER}' \\
      ${CHART_REF}
  cosign blob command (run for the source tarball, the per-platform
  archive, and checksums.txt):
    cosign verify-blob \\
      --bundle '<artifact>.sigstore.json' \\
      --certificate-identity-regexp '${IDENTITY_REGEX}' \\
      --certificate-oidc-issuer '${ISSUER}' \\
      '<artifact>'
  checksum command:
    sha256sum --check --ignore-missing '${CHECKSUMS_FILE}'
  provenance command:
    gh attestation verify '${BINARY_ARCHIVE}' --repo '${REPO}'
EOF
  exit 0
fi

# Caps the total no-signatures backoff, measured from VERIFY_STARTED_AT below.
# With a state dir the start is shared across the workflow's outer reruns of
# this script, so the cap covers the whole verification and not each attempt;
# without one it is per process. Validated before the tool checks so a bad value is
# a usage error (2) wherever the script runs. A wait that would pass it ends
# the run with EXIT_SIGNATURE_MISSING.
VERIFY_DEADLINE_SECONDS="${SOCKGUARD_VERIFY_DEADLINE_SECONDS:-1200}"
case "${VERIFY_DEADLINE_SECONDS}" in
  '' | *[!0-9]*)
    echo "verify-published-release.sh: SOCKGUARD_VERIFY_DEADLINE_SECONDS must be a non-negative integer" >&2
    exit 2
    ;;
esac

REQUIRED_TOOLS=(cosign gh sha256sum)
if [ "${CHART_ONLY}" -eq 1 ]; then
  REQUIRED_TOOLS=(cosign)
fi
for tool in "${REQUIRED_TOOLS[@]}"; do
  if ! command -v "${tool}" >/dev/null; then
    echo "verify-published-release.sh: ${tool} not found on PATH" >&2
    exit 1
  fi
done

# Images that already verified are recorded here so the workflow's outer
# retry of this whole script skips them instead of re-verifying (and
# re-waiting on) work that passed. The first run's start time lives here too,
# so the signature wait deadline spans reruns. Only active on a CI runner (RUNNER_TEMP) or
# when SOCKGUARD_VERIFY_STATE_DIR is set, so a local rerun never trusts a
# stale marker.
VERIFY_STATE_DIR=""
if [ -n "${SOCKGUARD_VERIFY_STATE_DIR:-}" ]; then
  VERIFY_STATE_DIR="${SOCKGUARD_VERIFY_STATE_DIR}"
elif [ -n "${RUNNER_TEMP:-}" ]; then
  VERIFY_STATE_DIR="${RUNNER_TEMP}/sockguard-verify-${RELEASE_TAG}"
fi
if [ -n "${VERIFY_STATE_DIR}" ]; then
  mkdir -p "${VERIFY_STATE_DIR}"
fi

# Waits (seconds) between attempts while a registry has not surfaced the
# signature yet: about 11 minutes in all. quay.io is eventually consistent on
# the signature tag; v3.5.5 saw "no signatures found" for over 13 minutes.
SIGNATURE_LAG_BACKOFF=(5 15 30 60 120 180 240)
# Any other failure keeps the short retry, which cushions a one-off network error.
OTHER_FAILURE_ATTEMPTS=3
# Exit code once "no signatures found" outlasts the backoff or the deadline.
# The workflow's outer retry loops stop on it instead of multiplying the wait.
EXIT_SIGNATURE_MISSING=75
# Epoch seconds when verification began. With a state dir, the first run
# records it and later runs reuse it. A missing, non-numeric, oversized (over 11
# digits, which would overflow the integer test) or future value (clock skew, a
# corrupt file) falls back to now and is rewritten.
VERIFY_STARTED_AT="$(date +%s)"
if [ -n "${VERIFY_STATE_DIR}" ]; then
  started_file="${VERIFY_STATE_DIR}/.verify-started-at"
  recorded=""
  if [ -f "${started_file}" ]; then
    recorded="$(head -n 1 "${started_file}" 2>/dev/null || true)"
  fi
  case "${recorded}" in
    '' | *[!0-9]* | [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]*) printf '%s\n' "${VERIFY_STARTED_AT}" >"${started_file}" ;;
    *)
      if [ "${recorded}" -gt "${VERIFY_STARTED_AT}" ]; then
        printf '%s\n' "${VERIFY_STARTED_AT}" >"${started_file}"
      else
        VERIFY_STARTED_AT="${recorded}"
      fi
      ;;
  esac
fi

verify_image() {
  local image="$1"
  local marker=""
  if [ -n "${VERIFY_STATE_DIR}" ]; then
    marker="${VERIFY_STATE_DIR}/$(printf '%s' "${image}" | tr -c 'A-Za-z0-9._-' '_')"
    if [ -e "${marker}" ]; then
      echo "==> cosign verify ${image} (already verified in this run, skipping)"
      return 0
    fi
  fi
  echo "==> cosign verify ${image}"
  local attempt=0 err_file err wait exhausted=0
  err_file="$(mktemp)"
  while :; do
    attempt=$((attempt + 1))
    if cosign verify \
      --certificate-identity-regexp "${IDENTITY_REGEX}" \
      --certificate-oidc-issuer "${ISSUER}" \
      "${image}" >/dev/null 2>"${err_file}"; then
      rm -f "${err_file}"
      if [ -n "${marker}" ]; then
        : >"${marker}"
      fi
      return 0
    fi
    err="$(cat "${err_file}")"
    if grep -qi 'no signatures found' <<<"${err}"; then
      if [ "${attempt}" -gt "${#SIGNATURE_LAG_BACKOFF[@]}" ]; then
        exhausted=1
        break
      fi
      wait="${SIGNATURE_LAG_BACKOFF[$((attempt - 1))]}"
      if [ $(($(date +%s) - VERIFY_STARTED_AT + wait)) -gt "${VERIFY_DEADLINE_SECONDS}" ]; then
        exhausted=1
        break
      fi
      echo "==> no signatures found for ${image} yet (attempt ${attempt}); waiting ${wait}s for the registry" >&2
    else
      if [ "${attempt}" -ge "${OTHER_FAILURE_ATTEMPTS}" ]; then
        break
      fi
      wait=5
    fi
    sleep "${wait}"
  done
  printf '%s\n' "${err}" >&2
  rm -f "${err_file}"
  echo "==> FAIL: cosign verify ${image} after ${attempt} attempts" >&2
  if [ "${exhausted}" -eq 1 ]; then
    return "${EXIT_SIGNATURE_MISSING}"
  fi
  return 1
}

if [ "${CHART_ONLY}" -eq 0 ]; then
  for image in "${IMAGE_TAGS[@]}"; do
    verify_image "${image}"
  done
fi

# A Helm chart is an OCI artifact, so the documented command is the same
# cosign verify as the image's.
if [ "${VERIFY_CHART}" -eq 1 ]; then
  verify_image "${CHART_REF}"
fi

if [ "${CHART_ONLY}" -eq 1 ]; then
  exit 0
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "==> Downloading release assets for ${RELEASE_TAG}"
# `gh release download` honors GH_TOKEN; the workflow sets it. --pattern
# lets us pull just the tarball + the two verify-blob inputs so a missing
# .intoto.jsonl on a private-repo release does not break QA-6.
for asset in "${RELEASE_ASSETS[@]}"; do
  gh release download "${RELEASE_TAG}" \
    --repo "${REPO}" \
    --pattern "${asset}" \
    --dir "${WORK_DIR}" \
    --clobber
done

verify_blob_bundle() {
  local artifact="$1"
  echo "==> cosign verify-blob ${artifact} (sigstore bundle)"
  (cd "${WORK_DIR}" && cosign verify-blob \
    --bundle "${artifact}.sigstore.json" \
    --certificate-identity-regexp "${IDENTITY_REGEX}" \
    --certificate-oidc-issuer "${ISSUER}" \
    "${artifact}" >/dev/null)
}

verify_blob_bundle "${RELEASE_ARTIFACT}"
verify_blob_bundle "${BINARY_ARCHIVE}"
verify_blob_bundle "${CHECKSUMS_FILE}"

# The second documented route: verify checksums.txt once, then check an
# archive against it. --ignore-missing because only one of the four archives
# was downloaded above.
echo "==> sha256sum --check ${CHECKSUMS_FILE} (covers ${BINARY_ARCHIVE})"
(cd "${WORK_DIR}" && sha256sum --check --ignore-missing "${CHECKSUMS_FILE}" >/dev/null)

# Build provenance for the compiled archive. Retried like verify_image: this
# is an API lookup against GitHub's attestation store, not a local check.
echo "==> gh attestation verify ${BINARY_ARCHIVE}"
for attempt in 1 2 3; do
  if (cd "${WORK_DIR}" && gh attestation verify "${BINARY_ARCHIVE}" --repo "${REPO}" >/dev/null 2>&1); then
    break
  fi
  if [ "${attempt}" -eq 3 ]; then
    echo "==> FAIL: gh attestation verify ${BINARY_ARCHIVE} after 3 attempts" >&2
    exit 1
  fi
  sleep 5
done

echo "==> QA-6: all published artifacts verify against documented identity"
