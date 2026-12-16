#!/usr/bin/env bash
set -euo pipefail
# Print the nightly deep-fuzz matrix for one night as compact JSON.
#
#   select-nightly-half.sh <fuzzer-list.json> <all|a|b|auto> [epoch-seconds]
#
# The list is split by index parity: half a is the even indexes, half b the
# odd ones, so the halves partition the list exactly and a new target lands in
# one of them with no other edit. `auto` picks the half from the UTC day
# number (days since the epoch), which alternates strictly night to night, so
# every target runs at least every other night. Day-of-month parity would not:
# the 31st and the 1st are both odd.
#
# FUZZERS_ONLY (environment) is an optional comma- or newline-separated list of fuzz
# function names. When non-empty it selects exactly those entries from the
# full list, in list order, and the half is ignored. Names are trimmed and
# de-duplicated; a name that fails ^Fuzz[A-Za-z0-9_]+$ or is not in the list is
# an error, so a typo can never silently run nothing.

list_path="${1:?usage: select-nightly-half.sh <fuzzer-list.json> <all|a|b|auto> [epoch-seconds]}"
mode="${2:?usage: select-nightly-half.sh <fuzzer-list.json> <all|a|b|auto> [epoch-seconds]}"
now="${3:-$(date -u +%s)}"

jq -e 'type == "array" and length > 0' "${list_path}" >/dev/null || {
  echo "::error::select-nightly-half: ${list_path} is not a non-empty JSON array" >&2
  exit 1
}

case "${now}" in
  '' | *[!0-9]*)
    echo "::error::select-nightly-half: epoch-seconds must be a non-negative integer, got '${now}'" >&2
    exit 1
    ;;
esac

only="${FUZZERS_ONLY:-}"
only="${only//$'\r'/}"
only="${only//$'\n'/,}"
if [ -n "${only//[[:space:],]/}" ]; then
  wanted="[]"
  IFS=',' read -r -a raw_names <<<"${only}"
  for raw in "${raw_names[@]}"; do
    name="${raw#"${raw%%[![:space:]]*}"}"
    name="${name%"${name##*[![:space:]]}"}"
    [ -n "${name}" ] || continue
    if ! [[ ${name} =~ ^Fuzz[A-Za-z0-9_]+$ ]]; then
      echo "::error::select-nightly-half: invalid fuzzer name '${name}' (want Fuzz followed by letters, digits or underscores)" >&2
      exit 1
    fi
    if ! jq -e --arg n "${name}" 'any(.[]; .name == $n)' "${list_path}" >/dev/null; then
      echo "::error::select-nightly-half: unknown fuzzer '${name}' (not in ${list_path})" >&2
      exit 1
    fi
    wanted="$(jq -c --arg n "${name}" '. + [$n] | unique' <<<"${wanted}")"
  done
  jq -c --argjson w "${wanted}" 'map(select(.name as $n | $w | index($n)))' "${list_path}"
  exit 0
fi

if [ "${mode}" = "auto" ]; then
  if [ $(((now / 86400) % 2)) -eq 0 ]; then mode=a; else mode=b; fi
fi

case "${mode}" in
  all) jq -c . "${list_path}" ;;
  a) jq -c 'to_entries | map(select(.key % 2 == 0) | .value)' "${list_path}" ;;
  b) jq -c 'to_entries | map(select(.key % 2 == 1) | .value)' "${list_path}" ;;
  *)
    echo "::error::select-nightly-half: unknown half '${mode}' (want all, a, b or auto)" >&2
    exit 1
    ;;
esac
