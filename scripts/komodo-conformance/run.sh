#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

project="sg-komodo-$(openssl rand -hex 6)"
server=conformance
sockguard="${SOCKGUARD_IMAGE:-ghcr.io/codeswhat/sockguard:3.0.0}"
core=ghcr.io/moghtech/komodo-core:2.3.4
periphery=ghcr.io/moghtech/komodo-periphery:2.3.4
mongo=mongo:8.0
probe=curlimages/curl:8.23.0
alpine=alpine:3.24

if [[ ! $sockguard =~ ^ghcr\.io/codeswhat/sockguard(:[[:alnum:]_.-]+(@sha256:[a-f0-9]{64})?|@sha256:[a-f0-9]{64})$ ]]; then
  printf '%s\n' 'Set SOCKGUARD_IMAGE to a tagged or digest-pinned ghcr.io/codeswhat/sockguard image.' >&2
  exit 2
fi

cleanup() {
  local status=$?
  if ((status != 0)); then
    docker logs "$project-proxy" >&2 || true
  fi
  docker rm -fv "$project-marker" "$project-proxy" "$project-seed" "$project-core" "$project-periphery" "$project-mongo" >/dev/null 2>&1 || true
  docker network rm "$project" >/dev/null 2>&1 || true
  docker volume rm "$project-policy" "$project-keys" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for ref in "$mongo" "$core" "$periphery" "$alpine" "$probe" "$sockguard"; do
  docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref"
done

docker network create "$project" >/dev/null
docker volume create "$project-policy" >/dev/null
docker volume create "$project-keys" >/dev/null
docker create --name "$project-seed" -v "$project-policy:/policy" "$alpine" >/dev/null
docker cp "$repo_root/app/configs/komodo.yaml" "$project-seed:/policy/sockguard.yaml"
docker rm "$project-seed" >/dev/null

gid="$(docker run --rm -v /var/run/docker.sock:/daemon.sock:ro "$alpine" stat -c %g /daemon.sock)"
docker run -d --name "$project-marker" --network "$project" "$alpine" sleep 600 >/dev/null
docker run -d --name "$project-proxy" --network "$project" --network-alias sockguard \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --group-add "$gid" \
  -v "$project-policy:/etc/sockguard:ro" -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -e SOCKGUARD_LISTEN_ADDRESS=:2375 -e SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true \
  -e SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true "$sockguard" >/dev/null

database_pass="$(openssl rand -hex 24)"
admin_pass="$(openssl rand -hex 24)"
session_key="$(openssl rand -hex 32)"
docker run -d --name "$project-mongo" --network "$project" --network-alias mongo \
  -e MONGO_INITDB_ROOT_USERNAME=conformance -e "MONGO_INITDB_ROOT_PASSWORD=$database_pass" \
  "$mongo" --quiet --wiredTigerCacheSizeGB 0.25 >/dev/null
# Use the same network address as Core. Mongo's temporary init server is loopback-only.
deadline=$((SECONDS + 90))
until docker exec "$project-mongo" sh -c '
  exec mongosh "mongodb://mongo:27017/admin?serverSelectionTimeoutMS=2000" --quiet \
    --username "$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" \
    --eval "if (db.adminCommand({ping: 1}).ok !== 1) quit(1)"
' >/dev/null 2>&1; do
  if ((SECONDS >= deadline)); then
    printf '%s\n' 'FAIL: Mongo did not accept authenticated connections on the test network' >&2
    exit 1
  fi
  sleep 2
done
docker run -d --name "$project-core" --network "$project" --network-alias core --init \
  -v "$project-keys:/config/keys" -e KOMODO_HOST=http://core:9120 \
  -e KOMODO_DATABASE_ADDRESS=mongo:27017 -e KOMODO_DATABASE_USERNAME=conformance \
  -e "KOMODO_DATABASE_PASSWORD=$database_pass" -e KOMODO_LOCAL_AUTH=true \
  -e KOMODO_INIT_ADMIN_USERNAME=conformance -e "KOMODO_INIT_ADMIN_PASSWORD=$admin_pass" \
  -e "KOMODO_JWT_SECRET=$session_key" -e "KOMODO_FIRST_SERVER_NAME=$server" \
  -e KOMODO_PERIPHERY_PUBLIC_KEY=file:/config/keys/periphery.pub "$core" >/dev/null
docker run -d --name "$project-periphery" --network "$project" --init \
  -v "$project-keys:/config/keys" -e DOCKER_HOST=tcp://sockguard:2375 \
  -e PERIPHERY_CORE_ADDRESS=ws://core:9120 -e "PERIPHERY_CONNECT_AS=$server" \
  -e PERIPHERY_CORE_PUBLIC_KEYS=file:/config/keys/core.pub \
  -e PERIPHERY_DISABLE_TERMINALS=true -e PERIPHERY_DISABLE_CONTAINER_TERMINALS=true "$periphery" >/dev/null

request() {
  docker run --rm --network "$project" "$probe" --max-time 8 "$@"
}

credentials="$(jq -cn --arg pass "$admin_pass" '{username:"conformance",password:$pass}')"
server_query="$(jq -cn --arg server "$server" '{server:$server}')"
deadline=$((SECONDS + 150))
session=''
while ((SECONDS < deadline)); do
  if signed="$(request -fsS -H 'Content-Type: application/json' --data "$credentials" \
    http://core:9120/auth/login/LoginLocalUser 2>/dev/null)" &&
    session="$(jq -er '.data.jwt | select(type=="string" and length>0)' <<<"$signed")"; then
    break
  fi
  sleep 2
done
if [[ -z $session ]]; then
  printf '%s\n' 'FAIL: unable to log in to the disposable Komodo Core' >&2
  exit 1
fi

deadline=$((SECONDS + 150))
connected=0
while ((SECONDS < deadline)); do
  if inventory="$(request -fsS -H 'Content-Type: application/json' -H "Authorization: Bearer $session" \
    --data "$server_query" http://core:9120/read/ListContainers 2>/dev/null)" &&
    jq -e --arg marker "$project-marker" 'any(.[]; .name == $marker)' <<<"$inventory" >/dev/null; then
    connected=1
    break
  fi
  sleep 2
done
if [[ $connected != 1 ]]; then
  printf '%s\n' 'FAIL: Core did not list the test container through Periphery' >&2
  exit 1
fi

printf '%s\n' 'PASS: Komodo Core returned the disposable container through Periphery and Sockguard'
test "$(request -sS -o /dev/null -w '%{http_code}' http://sockguard:2375/swarm)" = 403
printf '%s\n' 'PASS: unrelated Swarm endpoint denied'
observed="$(docker logs "$project-proxy" 2>&1 | jq -R -cs '
  [split("\n")[] | fromjson? | select(.method and .path and .status)
    | {method, path: (.path
        | sub("^/v[0-9.]+/"; "/")
        | sub("^/(?<kind>images|containers|networks|volumes)/.+/(?<route>[^/]+)$"; "/\(.kind)/*/\(.route)")),
       status, decision}]
  | unique
')"
jq -e 'any(.[]; .method == "GET" and .path == "/containers/json" and .status == 200 and .decision == "allow")
  and any(.[]; .method == "GET" and .path == "/swarm" and .status == 403 and .decision == "deny")
' <<<"$observed" >/dev/null
printf 'Access log evidence: %s\n' "$observed"
docker image inspect "$sockguard" "$core" "$periphery" "$mongo" --format '{{json .RepoDigests}}'
