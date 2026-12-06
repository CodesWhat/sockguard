#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

project="sg-woodpecker-$(openssl rand -hex 6)"
owner="com.sockguard.owner=$project"
sockguard="${SOCKGUARD_IMAGE:-test/$project}"
woodpecker=woodpeckerci/woodpecker-cli:v3.21.0
probe=curlimages/curl:8.23.0
alpine=alpine:3.24

cleanup() {
  docker rm -fv "$project-cli" "$project-proxy" "$project-seed" >/dev/null 2>&1 || true
  docker ps -aq --filter "label=$owner" | while IFS= read -r id; do
    docker rm -fv "$id" >/dev/null 2>&1 || true
  done
  docker network ls -q --filter "label=$owner" | while IFS= read -r id; do
    docker network rm "$id" >/dev/null 2>&1 || true
  done
  docker volume ls -q --filter "label=$owner" | while IFS= read -r volume; do
    docker volume rm "$volume" >/dev/null 2>&1 || true
  done
  docker network rm "$project" >/dev/null 2>&1 || true
  docker volume rm "$project-test" >/dev/null 2>&1 || true
  docker image rm "test/$project" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [[ -z ${SOCKGUARD_IMAGE:-} ]]; then
  docker build -t "$sockguard" "$repo_root"
fi
for ref in "$alpine" "$probe" "$woodpecker" "$sockguard"; do
  docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref"
done

docker network create --internal "$project" >/dev/null
docker volume create "$project-test" >/dev/null
docker create -i --name "$project-seed" -v "$project-test:/test" "$alpine" \
  sh -c 'umask 022; cat > /test/sockguard.yaml' >/dev/null
sed "s/^  owner: woodpecker$/  owner: $project/" "$repo_root/app/configs/woodpecker.yaml" |
  docker start -ai "$project-seed" >/dev/null
docker cp "$repo_root/scripts/woodpecker-conformance/pipeline.yaml" "$project-seed:/test/pipeline.yaml"
docker rm "$project-seed" >/dev/null

gid="$(docker run --rm -v /var/run/docker.sock:/daemon.sock:ro "$alpine" stat -c %g /daemon.sock)"
docker run -d --name "$project-proxy" --network "$project" --network-alias sockguard \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --group-add "$gid" \
  -v "$project-test:/etc/sockguard:ro" -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -e SOCKGUARD_LISTEN_ADDRESS=:2375 -e SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true \
  -e SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true "$sockguard" >/dev/null

request() {
  docker run --rm --network "$project" "$probe" --max-time 5 "$@"
}

access_evidence() {
  docker logs "$project-proxy" 2>&1 | jq -R -cs '
    [split("\n")[] | fromjson? | select(.method and .path and .status)
      | .path |= sub("^/v[0-9.]+/"; "/")
      | .path |= sub("^/(?<kind>containers|networks)/[^/]+/(?<route>[^/]+)$"; "/\(.kind)/*/\(.route)")
      | if .method == "DELETE" then .path |= sub("^/(?<kind>containers|networks|volumes)/[^/]+$"; "/\(.kind)/*") else . end
      | {method, path, status, decision}]
    | unique
  '
}
deadline=$((SECONDS + 20))
until request -fsS http://sockguard:2375/health >/dev/null 2>&1; do
  if ((SECONDS >= deadline)); then
    printf '%s\n' 'FAIL: Sockguard is not ready' >&2
    exit 1
  fi
  sleep 1
done

if ! output="$(docker run --rm --name "$project-cli" --network "$project" \
  -v "$project-test:/test:ro" "$woodpecker" exec --local=false --pipeline-event=push --timeout=3m \
  --backend-engine docker --backend-docker-host tcp://sockguard:2375 /test/pipeline.yaml 2>&1)"; then
  printf '%s\n' "$output" >&2
  access_evidence >&2
  exit 1
fi
printf '%s\n' "$output"
grep -Fq SOCKGUARD_WOODPECKER_WORKSPACE_OK <<<"$output"
if grep -Fq 'could not destroy all containers' <<<"$output"; then
  printf '%s\n' 'FAIL: Woodpecker reported a workflow teardown error' >&2
  exit 1
fi
missing="$(request -sS -X POST -w '\n%{http_code}' "http://sockguard:2375/containers/$project-absent/stop")"
test "${missing##*$'\n'}" = 404
jq -e '.message == "No such container"' <<<"${missing%$'\n'*}" >/dev/null
test "$(request -sS -o /dev/null -w '%{http_code}' http://sockguard:2375/images/json)" = 403

observed="$(access_evidence)"
printf 'Access log evidence: %s\n' "$observed"
jq -e '
  def allowed($method; $path; $status):
    any(.[]; .method == $method and .path == $path and .status == $status and .decision == "allow");
  allowed("POST"; "/volumes/create"; 201)
  and allowed("POST"; "/networks/create"; 201)
  and allowed("POST"; "/containers/create"; 201)
  and allowed("POST"; "/containers/*/start"; 204)
  and allowed("GET"; "/containers/*/logs"; 200)
  and allowed("DELETE"; "/containers/*"; 204)
  and allowed("DELETE"; "/networks/*"; 204)
  and allowed("DELETE"; "/volumes/*"; 204)
  and any(.[]; .method == "GET" and .path == "/images/json" and .status == 403 and .decision == "deny")
' <<<"$observed" >/dev/null
remaining_containers="$(docker ps -aq --filter "label=$owner")"
test -z "$remaining_containers"
remaining_networks="$(docker network ls -q --filter "label=$owner")"
test -z "$remaining_networks"
remaining_volumes="$(docker volume ls -q --filter "label=$owner")"
test -z "$remaining_volumes"
printf '%s\n' 'PASS: Woodpecker shared a workspace, streamed the step logs, and removed the workflow resources through Sockguard'
docker image inspect "$sockguard" "$woodpecker" "$alpine" --format '{{.Id}} {{json .RepoDigests}}'
