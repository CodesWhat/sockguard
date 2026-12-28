#!/usr/bin/env bash
# Shows the real sockguard startup: builds the binary from this tree and runs
# `sockguard serve` with the discovery preset against a local stub upstream, in
# your terminal, for about two seconds. Only the socket paths are changed. What
# you see depends on the terminal, so the color logo needs COLORTERM=truecolor
# or 24bit. Usage:
#
#   bash scripts/show-banner.sh
#
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Under /tmp because unix socket paths are limited to 104 bytes on macOS.
tmp="$(mktemp -d /tmp/sg.XXXXXX)"
stub=""
proxy=""

# shellcheck disable=SC2317,SC2329 # invoked indirectly by the EXIT trap
cleanup() {
  for pid in $proxy $stub; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

cd "$repo"
version="$(git describe --tags --always --dirty)"
pkg=github.com/codeswhat/sockguard/v3/app/internal/version
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X $pkg.Version=${version#v} -X $pkg.Commit=$(git rev-parse HEAD) -X $pkg.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o "$tmp/sockguard" ./app/cmd/sockguard/

sed -e "s|/var/run/docker.sock|$tmp/docker.sock|" \
  -e "s|/var/run/sockguard-discovery.sock|$tmp/proxy.sock|" \
  app/configs/discovery.yaml >"$tmp/discovery.yaml"

python3 -I scripts/stub_upstream.py "$tmp/docker.sock" &
stub=$!
for _ in $(seq 50); do
  [ -S "$tmp/docker.sock" ] && break
  sleep 0.1
done
[ -S "$tmp/docker.sock" ] || {
  echo "stub upstream did not start" >&2
  exit 1
}

# A clean environment, so DOCKER_HOST or a SOCKGUARD_* variable can't point it at
# a real daemon. Only what decides the colors is passed on.
env -i PATH="$PATH" HOME="$tmp" TERM="${TERM:-dumb}" COLORTERM="${COLORTERM:-}" \
  NO_COLOR="${NO_COLOR:-}" FORCE_COLOR="${FORCE_COLOR:-}" \
  "$tmp/sockguard" serve -c "$tmp/discovery.yaml" &
proxy=$!
sleep 2
if kill -0 "$proxy" 2>/dev/null; then
  kill "$proxy"
fi
status=0
wait "$proxy" || status=$?
proxy=""
exit "$status"
