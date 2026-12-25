#!/usr/bin/env bash
# Attach the OpenVEX file to every published image repository as a keyless
# cosign attestation, then verify that the registry serves it back.
#
# Usage: attest-vex.sh --predicate <file>
# Env:   TAGS                  image tags, one per line
#        DIGEST                sha256:<64 hex> of the published manifest list
#        GITHUB_REPOSITORY
#        ATTEST_RETRY_SECONDS  base pause between retries (default 30)
set -euo pipefail

ATTEST_ATTEMPTS=3
VERIFY_ATTEMPTS=8
RETRY_SECONDS="${ATTEST_RETRY_SECONDS:-30}"

die() {
  echo "::error::$*" >&2
  exit 1
}

attest() {
  local image="$1" attempt=1 delay
  while ! cosign attest --yes --type openvex --predicate "${predicate}" "${image}"; do
    [ "${attempt}" -lt "${ATTEST_ATTEMPTS}" ] ||
      die "cosign attest failed after ${ATTEST_ATTEMPTS} attempts for ${image}"
    delay=$((attempt * RETRY_SECONDS))
    echo "::warning::cosign attest attempt ${attempt} failed for ${image}, retrying in ${delay}s"
    sleep "${delay}"
    attempt=$((attempt + 1))
  done
}

# Attestations from an earlier run stay on the digest, so any one match passes.
matches_predicate() {
  printf '%s\n' "$1" | jq -e -s --slurpfile want "${predicate}" '
    any(.[];
      (.payload | @base64d | fromjson)
      | .predicateType == "https://openvex.dev/ns"
        and .predicate.statements == $want[0].statements)' >/dev/null
}

# Docker Hub can take several minutes to expose a pushed attestation.
verify() {
  local image="$1" attempt=1 delay out
  while :; do
    # cosign's stderr goes straight to the job log.
    if out="$(cosign verify-attestation \
      --type openvex \
      --certificate-identity-regexp "^https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release-from-tag.yml@refs/tags/.+$" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "${image}")" && matches_predicate "${out}"; then
      echo "Verified the OpenVEX attestation on ${image}."
      return 0
    fi
    [ "${attempt}" -lt "${VERIFY_ATTEMPTS}" ] ||
      die "OpenVEX attestation verification failed for ${image}"
    delay=$((attempt * RETRY_SECONDS))
    [ "${delay}" -le 90 ] || delay=90
    echo "::warning::OpenVEX attestation not verified for ${image}; retrying in ${delay}s"
    sleep "${delay}"
    attempt=$((attempt + 1))
  done
}

predicate=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --predicate)
      [ "$#" -ge 2 ] || die "$1 needs a value."
      predicate="$2"
      shift 2
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[ -n "${predicate}" ] || die "--predicate is required."
[ -n "${GITHUB_REPOSITORY:-}" ] || die "GITHUB_REPOSITORY is required."
[[ "${DIGEST:-}" =~ ^sha256:[0-9a-f]{64}$ ]] || die "DIGEST must be sha256:<64 hex>, got '${DIGEST:-}'."
[ -f "${predicate}" ] || die "Predicate file not found: ${predicate}"
jq -e -s 'length == 1 and (.[0].statements | type == "array")' "${predicate}" >/dev/null ||
  die "Predicate is not an OpenVEX JSON document: ${predicate}"

# One attestation per repository covers every tag; only the last path segment
# carries a tag, so a registry port survives.
images=()
seen=" "
while IFS= read -r tag; do
  [ -n "${tag}" ] || continue
  repo="${tag}"
  last="${repo##*/}"
  if [[ "${last}" == *:* ]]; then
    repo="${repo%:*}"
  fi
  case "${seen}" in
    *" ${repo} "*) ;;
    *)
      seen="${seen}${repo} "
      images+=("${repo}@${DIGEST}")
      ;;
  esac
done <<< "${TAGS:-}"
[ "${#images[@]}" -gt 0 ] || die "No images found to attest."

for image in "${images[@]}"; do
  attest "${image}"
done
for image in "${images[@]}"; do
  verify "${image}"
done
