#!/usr/bin/env bash
# Helpers for turning a Go-style fuzz budget into a surrounding test timeout.
#
# Supported duration syntax is the subset used by Sockguard fuzz workflows:
# one or more integer h/m/s components, for example 60s, 15m, 1h, or 1h30m.

fuzz_duration_to_seconds() {
  local rest="${1:-}"
  local total=0

  if [[ -z $rest ]]; then
    return 1
  fi

  while [[ -n $rest ]]; do
    if [[ $rest =~ ^([0-9]+)(h|m|s)(.*)$ ]]; then
      local value="${BASH_REMATCH[1]}"
      local unit="${BASH_REMATCH[2]}"
      rest="${BASH_REMATCH[3]}"

      case "$unit" in
        h) total=$((total + (10#$value * 3600))) ;;
        m) total=$((total + (10#$value * 60))) ;;
        s) total=$((total + 10#$value)) ;;
      esac
    else
      return 1
    fi
  done

  printf '%d\n' "$total"
}

fuzz_seconds_to_go_duration() {
  local seconds="$1"
  local hours minutes remainder out

  case "$seconds" in
    '' | *[!0-9]*) return 1 ;;
  esac

  hours=$((seconds / 3600))
  remainder=$((seconds % 3600))
  minutes=$((remainder / 60))
  remainder=$((remainder % 60))
  out=""

  if [[ $hours -gt 0 ]]; then
    out+="${hours}h"
  fi
  if [[ $minutes -gt 0 ]]; then
    out+="${minutes}m"
  fi
  if [[ $remainder -gt 0 || -z $out ]]; then
    out+="${remainder}s"
  fi

  printf '%s\n' "$out"
}

fuzz_timeout_for_budget() {
  local budget="$1"
  local cushion_seconds="${2:-600}"
  local budget_seconds

  budget_seconds="$(fuzz_duration_to_seconds "$budget")" || return 1
  fuzz_seconds_to_go_duration "$((budget_seconds + cushion_seconds))"
}

# The flake retry only confirms a boundary flake is not a real failure, so it
# gets min(budget, 5m) instead of the full budget. That keeps attempt 1 plus
# the retry inside the job cap for every budget the cap check accepts.
FUZZ_RETRY_MAX_SECONDS=300
FUZZ_SETUP_HEADROOM_SECONDS=300

fuzz_retry_budget() {
  local budget_seconds

  budget_seconds="$(fuzz_duration_to_seconds "${1:-}")" || return 1
  if [[ $budget_seconds -gt $FUZZ_RETRY_MAX_SECONDS ]]; then
    budget_seconds=$FUZZ_RETRY_MAX_SECONDS
  fi
  fuzz_seconds_to_go_duration "$budget_seconds"
}

# Largest budget, in seconds, where budget + cushion + retry budget + the
# retry's own watchdog cushion + setup headroom still fits in the job cap
# (minutes), so a hung retry still leaves the post steps time to run. Prints 0
# when nothing fits.
fuzz_max_budget_seconds_for_cap() {
  local cap_minutes="$1"
  local cushion_seconds="${2:-600}"
  local avail max

  case "$cap_minutes" in
    '' | *[!0-9]*) return 1 ;;
  esac
  case "$cushion_seconds" in
    '' | *[!0-9]*) return 1 ;;
  esac

  avail=$((10#$cap_minutes * 60 - 2 * cushion_seconds - FUZZ_SETUP_HEADROOM_SECONDS))
  if [[ $avail -le 0 ]]; then
    printf '0\n'
    return 0
  fi
  if [[ $avail -ge $((2 * FUZZ_RETRY_MAX_SECONDS)) ]]; then
    max=$((avail - FUZZ_RETRY_MAX_SECONDS))
  else
    max=$((avail / 2))
  fi
  printf '%d\n' "$max"
}

# Fails with an ::error:: naming the maximum when the budget plus its retry
# would not fit the job cap, so the job never hits the cap silently.
fuzz_check_budget_fits_cap() {
  local budget="$1"
  local cap_minutes="$2"
  local cushion_seconds="${3:-600}"
  local budget_seconds max_seconds

  budget_seconds="$(fuzz_duration_to_seconds "$budget")" || return 1
  max_seconds="$(fuzz_max_budget_seconds_for_cap "$cap_minutes" "$cushion_seconds")" || return 1

  if [[ $budget_seconds -gt $max_seconds ]]; then
    echo "::error::fuzztime ${budget} does not fit the ${cap_minutes}m job cap with its ${cushion_seconds}s watchdog cushion, a retry of up to $((FUZZ_RETRY_MAX_SECONDS / 60))m plus its own ${cushion_seconds}s watchdog cushion and $((FUZZ_SETUP_HEADROOM_SECONDS / 60))m of setup. Maximum allowed: $(fuzz_seconds_to_go_duration "$max_seconds")." >&2
    return 1
  fi
}
