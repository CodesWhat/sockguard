#!/usr/bin/env bash
set -euo pipefail

suite_dir="$(cd "$(dirname "$0")" && pwd)"
repo_dir="$(cd "$suite_dir/../.." && pwd)"
preset="${1:-}"
sockguard="${SOCKGUARD_IMAGE:-ghcr.io/codeswhat/sockguard:3.0.0}"
alpine=alpine:3.24
probe=curlimages/curl:8.23.0

case "$preset" in
  uptime-kuma) consumer=louislam/uptime-kuma:2.5.12 ;;
  beszel) consumer=henrygd/beszel-agent:0.21.2 ;;
  arcane) consumer=getarcaneapp/manager:v3.1.1 ;;
  dockge) consumer=louislam/dockge:1.5.0 ;;
  *)
    printf '%s\n' 'Usage: run.sh {uptime-kuma|beszel|arcane|dockge}' >&2
    exit 2
    ;;
esac

if [[ ! $sockguard =~ ^ghcr\.io/codeswhat/sockguard(:[[:alnum:]_.-]+(@sha256:[a-f0-9]{64})?|@sha256:[a-f0-9]{64})$ ]]; then
  printf '%s\n' 'Set SOCKGUARD_IMAGE to a tagged or digest-pinned ghcr.io/codeswhat/sockguard image.' >&2
  exit 2
fi

project="sg-$preset-$(openssl rand -hex 6)"
scratch="$(mktemp -d)"
cleanup() {
  local status=$?
  if ((status != 0)); then
    docker logs "$project-proxy" >&2 || true
  fi
  docker rm -fv "$project-app" "$project-proxy" "$project-seed" "$project-marker" "$project-client" "$project-demo-1" >/dev/null 2>&1 || true
  docker network rm "$project" "${project}_default" >/dev/null 2>&1 || true
  docker volume rm "$project-policy" "$project-socket" >/dev/null 2>&1 || true
  rm -f "$scratch/identity" "$scratch/identity.pub"
  rmdir "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for image in "$alpine" "$probe" "$consumer" "$sockguard"; do
  docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
done
docker network create "$project" >/dev/null
docker volume create "$project-policy" >/dev/null
docker create --name "$project-seed" -v "$project-policy:/policy" "$alpine" >/dev/null
docker cp "$repo_dir/examples/compose/$preset/sockguard.yaml" "$project-seed:/policy/sockguard.yaml"
docker rm "$project-seed" >/dev/null

gid="$(docker run --rm -v /var/run/docker.sock:/daemon.sock:ro "$alpine" stat -c %g /daemon.sock)"
listener=(
  -e SOCKGUARD_LISTEN_ADDRESS=:2375
  -e SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true
  -e SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true
)
if [[ $preset == beszel ]]; then
  docker volume create "$project-socket" >/dev/null
  listener=(-e SOCKGUARD_LISTEN_SOCKET=/var/run/sockguard/sockguard.sock -v "$project-socket:/var/run/sockguard")
fi
docker run -d --name "$project-proxy" --network "$project" --network-alias sockguard \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --group-add "$gid" \
  -v "$project-policy:/etc/sockguard:ro" -v /var/run/docker.sock:/var/run/docker.sock:ro \
  "${listener[@]}" "$sockguard" >/dev/null
if [[ $preset != dockge ]]; then
  docker run -d --name "$project-marker" --network "$project" "$alpine" sleep 600 >/dev/null
fi

app() {
  docker run -d --name "$project-app" --network "$project" --network-alias app "$@" "$consumer" >/dev/null
}

request() {
  docker run --rm --network "$project" "$probe" --max-time 10 "$@"
}

require_denial() {
  local path="$1"
  test "$(request -sS -o /dev/null -w '%{http_code}' "$2/$path")" = 403
  printf 'PASS: unrelated /%s denied\n' "$path"
}

wait_for_dashboard() {
  local deadline=$((SECONDS + 100))
  until docker exec "$project-app" node -e '
    fetch(process.argv[1], {signal: AbortSignal.timeout(3000)})
      .then(response => {if (!response.ok) process.exitCode = 1})
      .catch(() => {process.exitCode = 1})
  ' "http://127.0.0.1:$1/socket.io/?EIO=4&transport=polling" 2>/dev/null; do
    if ((SECONDS >= deadline)); then
      printf 'FAIL: %s dashboard unavailable\n' "$preset" >&2
      return 1
    fi
    sleep 2
  done
}

kuma() {
  app -e UPTIME_KUMA_DB_TYPE=sqlite
  wait_for_dashboard 3001
  docker exec -i -e "KUMA_MARKER=$project-marker" "$project-app" node <"$suite_dir/kuma.cjs"
  require_denial images/json http://sockguard:2375
}

beszel() {
  ssh-keygen -q -t ed25519 -N '' -f "$scratch/identity"
  app -v "$project-socket:/var/run/sockguard:ro" \
    -e DOCKER_HOST=unix:///var/run/sockguard/sockguard.sock -e LISTEN=45876 -e "KEY=$(cat "$scratch/identity.pub")"
  docker run -d --name "$project-client" --network "$project" "$alpine" sleep 300 >/dev/null
  docker exec "$project-client" apk add --no-cache openssh-client >/dev/null
  docker cp "$scratch/identity" "$project-client:/tmp/conformance-key"
  local deadline=$((SECONDS + 85))
  local reply
  until reply="$(docker exec "$project-client" ssh -T -p 45876 -i /tmp/conformance-key \
    -o BatchMode=yes -o ConnectTimeout=4 -o ServerAliveInterval=4 -o ServerAliveCountMax=2 \
    -o UserKnownHostsFile=/tmp/conformance-hosts -o StrictHostKeyChecking=accept-new \
    conformance@app stats 2>/dev/null)" &&
    jq -e --arg marker "$project-marker" 'any(.container[]?; .n == $marker and (.c | type == "number") and (.m | type == "number"))' <<<"$reply" >/dev/null; do
    if ((SECONDS >= deadline)); then
      printf '%s\n' 'FAIL: Beszel agent did not report the marker' >&2
      return 1
    fi
    sleep 2
  done
  printf '%s\n' 'PASS: Beszel reported the marker through its SSH stats interface'
  test "$(docker run --rm --network "$project" --user 0:0 -v "$project-socket:/var/run/sockguard:ro" "$probe" \
    --unix-socket /var/run/sockguard/sockguard.sock --max-time 10 -sS -o /dev/null -w '%{http_code}' http://localhost/networks)" = 403
  printf '%s\n' 'PASS: unrelated /networks denied'
}

arcane() {
  local authentication encryption reply
  authentication="arc_$(openssl rand -hex 32)"
  encryption="$(openssl rand -hex 16)"
  app -e DOCKER_HOST=tcp://sockguard:2375 -e "ARCANE_ENCRYPTION_KEY=$encryption" -e "ARCANE_ADMIN_STATIC_API_KEY=$authentication"
  local deadline=$((SECONDS + 80))
  until reply="$(request -fsS -H "X-API-Key: $authentication" http://app:3552/api/agents/0/containers 2>/dev/null)" &&
    jq -e --arg marker "$project-marker" 'any(.. | strings; . == $marker or . == ("/" + $marker))' <<<"$reply" >/dev/null; do
    if ((SECONDS >= deadline)); then
      printf '%s\n' 'FAIL: Arcane did not return the marker inventory' >&2
      return 1
    fi
    sleep 2
  done
  printf '%s\n' 'PASS: Arcane returned the marker from its Docker inventory API'
  require_denial swarm http://sockguard:2375
}

dockge() {
  app -e DOCKER_HOST=tcp://sockguard:2375 -e DOCKGE_STACKS_DIR=/opt/stacks
  wait_for_dashboard 5001
  docker exec -i -e "CONFORMANCE_STACK=$project" "$project-app" node <"$suite_dir/dockge.cjs"
  require_denial swarm http://sockguard:2375
}

access_routes() {
  docker logs "$project-proxy" 2>&1 | jq -Rc '
    fromjson? | select(.method and .path and .status) |
    {method, path: (.path | sub("^/v[0-9.]+/"; "/") |
      sub("^/(?<kind>containers|images|networks|distribution)/.+/(?<route>[^/]+)$"; "/\(.kind)/*/\(.route)")),
      status, decision}
  ' | jq -s 'unique'
}

case "$preset" in
  uptime-kuma)
    kuma
    allowed=/containers/json
    denied=/images/json
    ;;
  beszel)
    beszel
    allowed=/containers/'*'/stats
    denied=/networks
    ;;
  arcane)
    arcane
    allowed=/containers/json
    denied=/swarm
    ;;
  dockge)
    dockge
    allowed=/containers/create
    denied=/swarm
    ;;
esac

evidence="$(access_routes)"
jq -e --arg allowed "$allowed" --arg denied "$denied" 'any(.[]; .path==$allowed and .status>=200 and .status<300 and .decision=="allow") and
  any(.[]; .path==$denied and .status==403 and .decision=="deny")' <<<"$evidence" >/dev/null
printf 'Access log evidence: %s\n' "$evidence"
docker image inspect "$sockguard" "$consumer" --format '{{json .RepoDigests}}'
