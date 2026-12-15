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
