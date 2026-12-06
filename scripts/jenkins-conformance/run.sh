#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

project="sg-jenkins-$(openssl rand -hex 6)"
controller="test/$project"
sockguard="${SOCKGUARD_IMAGE:-ghcr.io/codeswhat/sockguard:3.0.0}"
agent=docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21
probe=curlimages/curl:8.23.0
alpine=alpine:3.24

if [[ ! $sockguard =~ ^ghcr\.io/codeswhat/sockguard(:[[:alnum:]_.-]+(@sha256:[a-f0-9]{64})?|@sha256:[a-f0-9]{64})$ ]]; then
  printf '%s\n' 'Set SOCKGUARD_IMAGE to a tagged or digest-pinned ghcr.io/codeswhat/sockguard image.' >&2
  exit 2
fi

cleanup() {
  docker rm -fv "$project-controller" "$project-proxy" "$project-seed" >/dev/null 2>&1 || true
  docker ps -aq --filter "network=$project" | while IFS= read -r container; do
    docker rm -fv "$container" >/dev/null 2>&1 || true
  done
  docker network rm "$project" >/dev/null 2>&1 || true
  docker volume rm "$project-policy" >/dev/null 2>&1 || true
  docker image rm "$controller" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for ref in "$alpine" "$probe" "$sockguard" "$agent"; do
  docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref"
done
docker build -t "$controller" "$repo_root/scripts/jenkins-conformance"

docker network create --internal --label com.sockguard.owner=jenkins "$project" >/dev/null
docker volume create "$project-policy" >/dev/null
docker create --name "$project-seed" -v "$project-policy:/policy" "$alpine" >/dev/null
docker cp "$repo_root/app/configs/jenkins.yaml" "$project-seed:/policy/sockguard.yaml"
docker rm "$project-seed" >/dev/null

gid="$(docker run --rm -v /var/run/docker.sock:/daemon.sock:ro "$alpine" stat -c %g /daemon.sock)"
docker run -d --name "$project-proxy" --network "$project" --network-alias sockguard \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --group-add "$gid" \
  -v "$project-policy:/etc/sockguard:ro" -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -e SOCKGUARD_LISTEN_ADDRESS=:2375 -e SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP=true \
  -e SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS=true "$sockguard" >/dev/null
docker run -d --name "$project-controller" --network "$project" --network-alias controller --init \
  -e JAVA_OPTS=-Djenkins.install.runSetupWizard=false -e "CONFORMANCE_NETWORK=$project" \
  -e "CONFORMANCE_AGENT_IMAGE=$agent" "$controller" >/dev/null

request() {
  docker run --rm --network "$project" "$probe" --max-time 6 "$@"
}

access_evidence() {
  docker logs "$project-proxy" 2>&1 | jq -R -cs '
    [split("\n")[] | fromjson? | select(.method and .path and .status)
      | {method, path: (.path
          | sub("^/v[0-9.]+/"; "/")
          | sub("^/images/.+/json$"; "/images/*/json")),
         status, decision, reason_code}]
    | unique
  '
}

build=http://controller:8080/job/sockguard-conformance/1
deadline=$((SECONDS + 360))
result=''
while ((SECONDS < deadline)); do
  if json="$(request -fsS "$build/api/json?tree=result,builtOn" 2>/dev/null)" &&
    result="$(jq -er '.result | select(type=="string")' <<<"$json")"; then
    break
  fi
  sleep 3
done
if [[ $result != SUCCESS ]]; then
  printf 'FAIL: Jenkins job result %s\n' "${result:-unavailable}" >&2
  access_evidence >&2 || true
  docker logs "$project-controller" >&2 || true
  exit 1
fi
request -fsS "$build/consoleText" | grep -xF SOCKGUARD_JENKINS_AGENT_OK >/dev/null
if ! agent_node="$(jq -er '.builtOn | strings | select(test("^sockguard-conformance-[A-Za-z0-9_-]+$"))' <<<"$json")"; then
  printf '%s\n' 'FAIL: Jenkins did not report the inbound node for the job' >&2
  exit 1
fi
# The Docker plugin logs the container ID returned by create with the Jenkins node name.
agent_id="$(docker logs "$project-controller" 2>&1 |
  sed -nE "s/.*Started container ID ([a-f0-9]{64}) for node $agent_node from image:.*/\1/p" | sort -u)"
if [[ ! $agent_id =~ ^[a-f0-9]{64}$ ]]; then
  printf 'FAIL: could not identify the container provisioned for Jenkins node %s\n' "$agent_node" >&2
  exit 1
fi
printf '%s\n' 'PASS: Jenkins ran the job on the inbound Docker agent'

test "$(request -sS -o /dev/null -w '%{http_code}' http://sockguard:2375/swarm)" = 403
deadline=$((SECONDS + 120))
retired=0
while ((SECONDS < deadline)); do
  observed="$(access_evidence)"
  if jq -e --arg agent "$agent_id" '
    any(.[]; .method == "POST" and .path == "/containers/create" and .status == 201)
    and any(.[]; .method == "POST" and .path == ("/containers/" + $agent + "/start") and .status == 204)
    and any(.[]; .method == "DELETE" and .path == ("/containers/" + $agent) and .status == 204)
    and any(.[]; .method == "GET" and .path == "/swarm" and .status == 403 and .decision == "deny")
  ' <<<"$observed" >/dev/null; then
    retired=1
    break
  fi
  sleep 2
done
if [[ $retired != 1 ]]; then
  printf 'FAIL: expected agent lifecycle and denial were not observed\n%s\n' "$observed" >&2
  exit 1
fi
printf 'PASS: Jenkins provisioned and removed the agent through Sockguard\n'
printf 'Access log evidence: %s\n' "$observed"
docker image inspect "$sockguard" "$agent" --format '{{json .RepoDigests}}'
