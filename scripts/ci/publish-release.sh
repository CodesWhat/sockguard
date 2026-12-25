#!/usr/bin/env bash
# Keep the GitHub release a draft until every asset is attached, then publish it.
# Immutable releases lock the assets at publication, so nothing can be added later.
#
# Usage: publish-release.sh guard   --tag <tag> --latest <true|false>
#        publish-release.sh publish --tag <tag> --latest <true|false>
# Env:   GITHUB_REPOSITORY, GH_TOKEN
#        REQUIRE_IMMUTABLE=true  fail unless the published release is immutable
#        PUBLISH_RETRY_SECONDS   pause between retries (default 5)
set -euo pipefail

# Mirrors goos/goarch minus ignores in app/.goreleaser.yaml; a test keeps them equal.
PLATFORMS="linux_amd64 linux_arm64 linux_riscv64 darwin_amd64 darwin_arm64"
ATTEMPTS=5
RETRY_SECONDS="${PUBLISH_RETRY_SECONDS:-5}"

die() {
  echo "::error::$*" >&2
  exit 1
}

retry() {
  local attempt=1
  while ! "$@"; do
    if [ "${attempt}" -ge "${ATTEMPTS}" ]; then
      return 1
    fi
    attempt=$((attempt + 1))
    sleep "${RETRY_SECONDS}"
  done
}

# The by-tag endpoint returns published releases only: a draft is a 404, the
# same as no release. Anything else is unknown and must not pass as a 404.
guard() {
  local attempt=1 err newest
  while :; do
    if err="$(gh api "repos/${GITHUB_REPOSITORY}/releases/tags/${tag}" 2>&1 >/dev/null)"; then
      die "Release ${tag} is already published. Do not rerun this job after publication; see RELEASING.md, \"Recovering a partially published release\"."
    fi
    case "${err}" in
      *"(HTTP 404)"*)
        # Building would move the latest, major and minor image tags back.
        if overtaken; then
          die "${newest} is already out, so ${tag} can't be released any more. Ship a new patch instead."
        fi
        echo "No published release for ${tag}."
        return 0
        ;;
    esac
    echo "${err}" >&2
    if [ "${attempt}" -ge "${ATTEMPTS}" ]; then
      die "Could not tell whether release ${tag} is published."
    fi
    attempt=$((attempt + 1))
    sleep "${RETRY_SECONDS}"
  done
}

expected_assets() {
  local version="${tag#v}" source="sockguard-${tag}.tar.gz" platform archive
  printf '%s\n' checksums.txt checksums.txt.sigstore.json \
    "${source}" "${source}.sha256" "${source}.sigstore.json" "${source}.intoto.jsonl"
  for platform in ${PLATFORMS}; do
    archive="sockguard_${version}_${platform}.tar.gz"
    printf '%s\n' "${archive}" "${archive}.cyclonedx.json" "${archive}.sigstore.json"
  done
}

read_release() {
  release="$(gh release view "${tag}" --repo "${GITHUB_REPOSITORY}" --json isDraft,assets)"
}

check_assets() {
  local expected actual missing unexpected broken
  expected="$(expected_assets | LC_ALL=C sort)"
  actual="$(printf '%s' "${release}" | jq -r '.assets[].name' | LC_ALL=C sort)"
  missing="$(LC_ALL=C comm -23 <(printf '%s\n' "${expected}") <(printf '%s\n' "${actual}"))"
  unexpected="$(LC_ALL=C comm -13 <(printf '%s\n' "${expected}") <(printf '%s\n' "${actual}"))"
  broken="$(printf '%s' "${release}" |
    jq -r '.assets[] | select(.state != "uploaded" or .size == 0) | "\(.name) state=\(.state) size=\(.size)"')"

  if [ -z "${missing}${unexpected}${broken}" ]; then
    echo "All expected assets are attached to ${tag}."
    return 0
  fi
  printf 'Missing assets:\n%s\n' "${missing:-(none)}" >&2
  printf 'Unexpected assets:\n%s\n' "${unexpected:-(none)}" >&2
  printf 'Incomplete assets:\n%s\n' "${broken:-(none)}" >&2
  die "Release ${tag} does not carry exactly the expected assets; not publishing."
}

# Sets `newest` to the current latest release's tag, empty when there is none.
read_latest() {
  local out
  if out="$(gh api "repos/${GITHUB_REPOSITORY}/releases/latest" 2>&1)"; then
    newest="$(printf '%s' "${out}" | jq -r '.tag_name')"
    return 0
  fi
  case "${out}" in
    *"(HTTP 404)"*) newest="" ;;
    *)
      echo "${out}" >&2
      return 1
      ;;
  esac
}

# A late rerun reuses the latest=true its run computed. Succeeds, with `newest`
# set, when a newer release has overtaken this one since.
overtaken() {
  newest=""
  [ "${latest}" = "true" ] || return 1
  retry read_latest || die "Could not read the current latest release."
  [ -n "${newest}" ] && [ "${newest}" != "${tag}" ] &&
    [ "$(printf '%s\n' "${tag}" "${newest}" | sort -V | tail -n 1)" = "${newest}" ]
}

# An overtaken release must not take "latest" back.
keep_latest_forward() {
  local newest
  if overtaken; then
    echo "${newest} is newer than ${tag}; publishing ${tag} without marking it latest."
    latest="false"
  fi
}

# Sets `immutable`; fails while the release is not yet in the wanted state.
read_published() {
  local published
  published="$(gh api "repos/${GITHUB_REPOSITORY}/releases/tags/${tag}")" || return 1
  immutable="$(printf '%s' "${published}" | jq -r '.immutable // false')"
  [ "${REQUIRE_IMMUTABLE:-}" != "true" ] || [ "${immutable}" = "true" ]
}

publish() {
  local release immutable="unknown" draft

  retry read_release || die "Could not read release ${tag}."
  check_assets

  draft="$(printf '%s' "${release}" | jq -r '.isDraft')"
  if [ "${draft}" = "true" ]; then
    keep_latest_forward
    # gh ignores --verify-tag unless --tag is passed too. Without the check,
    # publishing a draft whose tag is gone would create a new tag.
    retry gh release edit "${tag}" --repo "${GITHUB_REPOSITORY}" \
      --draft=false "--latest=${latest}" --tag "${tag}" --verify-tag ||
      die "Could not publish release ${tag}."
  else
    echo "Release ${tag} is already published; leaving it as it is."
  fi

  if ! retry read_published; then
    if [ "${immutable}" = "unknown" ]; then
      die "Release ${tag} does not read back as published."
    fi
    die "Release ${tag} is published but immutable is ${immutable}; check the repository's immutable releases setting."
  fi
  echo "Release ${tag} is published (immutable: ${immutable})."
}

mode="${1:-}"
[ "$#" -eq 0 ] || shift
tag=""
latest=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --tag) tag="${2:-}" ;;
    --latest) latest="${2:-}" ;;
    *) die "Unknown argument: $1" ;;
  esac
  [ "$#" -ge 2 ] || die "$1 needs a value."
  shift 2
done

[ -n "${tag}" ] || die "--tag is required."
[ -n "${GITHUB_REPOSITORY:-}" ] || die "GITHUB_REPOSITORY is required."

case "${mode}" in
  guard | publish)
    case "${latest}" in
      true | false) ;;
      *) die "--latest must be true or false, got '${latest}'." ;;
    esac
    "${mode}"
    ;;
  *) die "Usage: publish-release.sh guard|publish --tag <tag> --latest <true|false>" ;;
esac
