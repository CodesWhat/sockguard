import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const root = resolve(import.meta.dirname, "..");
const source = readFileSync(join(root, "scripts/tri-tool-conformance/run-matrix.sh"), "utf8");
const start = source.indexOf('  local doc="" dd_id="" dd_agent="" remaining');
const end = source.indexOf('  dd_id="$(jq', start);
assert.ok(start > 0 && end > start, "store-poll anchors moved in run-matrix.sh");
const polling = source.slice(start, end);

for (const [label, delay, expected] of [
  ["in time", "0", 0],
  ["after deadline", "2", 1],
]) {
  test(`store poll accepts a matching document only ${label}`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const result = spawnSync(
      "bash",
      [
        "-c",
        `
      set -euo pipefail
      SCRATCH_DIR="$1"
      STORE_SYNC_TIMEOUT=1
      sentinel=fixture
      # Virtual clock: the poll reads and sleeps through these hooks, so the
      # deadline is exercised without depending on real elapsed time.
      printf 0 > "$SCRATCH_DIR/clock"
      store_poll_now() { cat "$SCRATCH_DIR/clock"; }
      store_poll_sleep() { printf '%s' "$(($(store_poll_now) + $1))" > "$SCRATCH_DIR/clock"; }
      curl() {
        printf '%s\\n' "$@" > "$SCRATCH_DIR/curl-args"
        store_poll_sleep "${delay}"
        printf '%s' '{"data":[{"name":"fixture","id":"id","agent":"agent"}]}' > "$SCRATCH_DIR/containers-response.json"
        printf 200
      }
      record_result() { printf '%s\\n' "$*"; }
      poll() {
        local name=store-sync
        ${polling}
      }
      poll
    `,
        "fixture",
        dir,
      ],
      { cwd: root, encoding: "utf8", timeout: 5000 },
    );
    assert.equal(result.status, expected, result.stdout + result.stderr);
    const args = readFileSync(join(dir, "curl-args"), "utf8").trim().split("\n");
    assert.equal(
      args[args.indexOf("--max-time") + 1],
      "1",
      "curl must fit inside the remaining window",
    );
    if (expected) assert.match(result.stdout, /never appeared/);
  });
}

for (const [label, appearsAfter, expected] of [
  ["appears after several misses", 4, 0],
  ["never appears", 1000, 1],
]) {
  test(`store poll keeps polling and nudges a rescan when the sentinel ${label}`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const result = spawnSync(
      "bash",
      [
        "-c",
        `
      set -euo pipefail
      SCRATCH_DIR="$1"
      STORE_SYNC_TIMEOUT=60
      sentinel=fixture
      printf 0 > "$SCRATCH_DIR/clock"
      printf 0 > "$SCRATCH_DIR/polls"
      printf 0 > "$SCRATCH_DIR/refreshes"
      store_poll_now() { cat "$SCRATCH_DIR/clock"; }
      store_poll_sleep() { printf '%s' "$(($(store_poll_now) + $1))" > "$SCRATCH_DIR/clock"; }
      curl() {
        local polls=$(($(cat "$SCRATCH_DIR/polls") + 1))
        printf '%s' "$polls" > "$SCRATCH_DIR/polls"
        store_poll_sleep 1
        if ((polls >= ${appearsAfter})); then
          printf '%s' '{"data":[{"name":"fixture","id":"id","agent":"agent"}]}' > "$SCRATCH_DIR/containers-response.json"
        else
          printf '%s' '{"data":[]}' > "$SCRATCH_DIR/containers-response.json"
        fi
        printf 200
      }
      # A rescan that fails must not change the outcome: it is only a nudge.
      store_poll_refresh() {
        printf '%s' "$(($(cat "$SCRATCH_DIR/refreshes") + 1))" > "$SCRATCH_DIR/refreshes"
        return 1
      }
      record_result() { printf '%s\\n' "$*"; }
      poll() {
        local name=store-sync
        ${polling}
      }
      poll
    `,
        "fixture",
        dir,
      ],
      { cwd: root, encoding: "utf8", timeout: 5000 },
    );
    assert.equal(result.status, expected, result.stdout + result.stderr);
    assert.ok(
      Number(readFileSync(join(dir, "refreshes"), "utf8")) >= 1,
      "a miss must ask drydock to rescan",
    );
    assert.match(result.stderr, /store poll 1: sentinel not in drydock's store yet/);
    if (expected) {
      assert.match(result.stdout, /never appeared/);
      assert.ok(
        Number(readFileSync(join(dir, "polls"), "utf8")) >= 8,
        "must keep polling across the window",
      );
    }
  });
}

test("store poll rescan posts to each docker watcher's inventory endpoint and tolerates failures", (t) => {
  const fnStart = source.indexOf("store_poll_refresh() {");
  const fnEnd = source.indexOf("\n}\n", fnStart) + 3;
  assert.ok(fnStart > 0 && fnEnd > fnStart, "store_poll_refresh anchors moved in run-matrix.sh");
  const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = spawnSync(
    "bash",
    [
      "-c",
      `
      set -euo pipefail
      SCRATCH_DIR="$1"
      ${source.slice(fnStart, fnEnd)}
      curl() {
        local out="" url="" method=GET
        while (($#)); do
          case "$1" in
            --output) out="$2"; shift ;;
            -X) method="$2"; shift ;;
            http*) url="$1" ;;
          esac
          shift
        done
        printf '%s %s\\n' "$method" "$url" >> "$SCRATCH_DIR/requests"
        if [ "$method" = GET ]; then
          printf '%s' '{"data":[{"type":"docker","name":"local","agent":"a b"},{"type":"docker","name":"plain"},{"type":"other","name":"x"}]}' > "$out"
          printf 200
        else
          case "$url" in
            *plain*) printf 404; return 0 ;;
          esac
          printf 200
        fi
      }
      store_poll_refresh 30
    `,
      "fixture",
      dir,
    ],
    { cwd: root, encoding: "utf8", timeout: 5000 },
  );
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const requests = readFileSync(join(dir, "requests"), "utf8").trim().split("\n");
  assert.deepEqual(requests, [
    "GET http://127.0.0.1:3000/api/v1/watchers?limit=200",
    "POST http://127.0.0.1:3000/api/v1/watchers/docker/local/a%20b/inventory",
    "POST http://127.0.0.1:3000/api/v1/watchers/docker/plain/inventory",
  ]);
  assert.match(result.stderr, /rescan of watcher docker\/plain answered 404/);
  assert.match(result.stderr, /rescan 1 docker watcher\(s\), 1 failed/);
});
