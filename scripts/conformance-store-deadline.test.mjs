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
      store_poll_diagnose() { printf "diagnose-stub"; }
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
    assert.match(result.stderr, /store poll 1: drydock answered HTTP 200/);
    if (expected) assert.match(result.stdout, /never appeared/);
  });
}

const harness = (body) => `
      set -euo pipefail
      SCRATCH_DIR="$1"
      STORE_SYNC_TIMEOUT=20
      sentinel=fixture
      printf 0 > "$SCRATCH_DIR/clock"
      store_poll_now() { cat "$SCRATCH_DIR/clock"; }
      store_poll_sleep() { printf '%s' "$(($(store_poll_now) + $1))" > "$SCRATCH_DIR/clock"; }
      store_poll_diagnose() { printf 'diagnose-stub'; }
      record_result() { printf '%s\\n' "$*"; }
      ${body}
      poll() {
        local name=store-sync
        ${polling}
      }
      poll
    `;

test("store poll logs every attempt and reports the counts when curl never gets a response", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = spawnSync(
    "bash",
    [
      "-c",
      harness(
        `curl() {
          if [[ " $* " == *" --show-error "* ]]; then
            echo 'curl: (28) Operation timed out' >&2
          fi
          store_poll_sleep 10
          return 28
        }`,
      ),
      "fixture",
      dir,
    ],
    { cwd: root, encoding: "utf8", timeout: 5000 },
  );
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(
    result.stderr,
    /store poll 1: no response from drydock \(curl exit 28: curl: \(28\) Operation timed out/,
  );
  assert.match(result.stdout, /0 poll\(s\) answered, [1-9][0-9]* got no response; diagnose-stub/);
});

test("store poll logs a miss per answered attempt and keeps polling to the deadline", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = spawnSync(
    "bash",
    [
      "-c",
      harness(`curl() {
        store_poll_sleep 1
        printf '%s' '{"data":[{"name":"other"}]}' > "$SCRATCH_DIR/containers-response.json"
        printf 200
      }`),
      "fixture",
      dir,
    ],
    { cwd: root, encoding: "utf8", timeout: 5000 },
  );
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(
    result.stderr,
    /store poll 1: sentinel not in drydock's store yet \(200, 1 containers, \d+s left\)/,
  );
  assert.match(result.stderr, /store poll 3: sentinel not in drydock's store yet/);
  assert.match(
    result.stdout,
    /within 20s \([1-9][0-9]* poll\(s\) answered, 0 got no response; diagnose-stub\)/,
  );
});

const fnStart = source.indexOf("store_poll_diagnose() {");
const fnEnd = source.indexOf("\n}\n", fnStart) + 3;
assert.ok(fnStart > 0 && fnEnd > fnStart, "store_poll_diagnose anchors moved in run-matrix.sh");
const diagnose = source.slice(fnStart, fnEnd);

test("timeout omits stale inventory after a final unanswered store poll", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = spawnSync(
    "bash",
    [
      "-c",
      harness(`
        BUNDLE_DIR="$SCRATCH_DIR"
        sudo() { return 1; }
        ${diagnose}
        curl() {
          if (( $(store_poll_now) == 0 )); then
            printf '%s' '{"data":[{"name":"old-inventory"}]}' > "$SCRATCH_DIR/containers-response.json"
            printf 200
          else
            store_poll_sleep 15
            return 28
          fi
        }`),
      "fixture",
      dir,
    ],
    { cwd: root, encoding: "utf8", timeout: 5000 },
  );
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stdout, /1 poll\(s\) answered, 1 got no response/);
  assert.doesNotMatch(result.stdout, /old-inventory/);
  assert.match(result.stdout, /drydock store inventory unavailable/);
});

for (const [label, portwingBody, verdict] of [
  [
    "finds a slash-prefixed name",
    '[{"name":"/fixture"}]',
    /Portwing's own \/api\/containers lists the sentinel after the timeout$/,
  ],
  ["finds a bare name", '[{"name":"fixture"}]', /lists the sentinel after the timeout$/],
  [
    "ignores similar names and labels",
    '[{"name":"/fixture-copy","labels":{"source":"fixture"}}]',
    /does not list the sentinel after the timeout$/,
  ],
  ["cannot read an invalid inventory", '{"error":"bad response"}', /invalid inventory/],
  ["reports an empty list", "[]", /does not list the sentinel after the timeout$/],
]) {
  test(`Portwing inventory diagnosis ${label}`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "sockguard-store-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const result = spawnSync(
      "bash",
      [
        "-c",
        `
      set -euo pipefail
      SCRATCH_DIR="$1"
      BUNDLE_DIR="$1"
      printf secret > "$1/portwing_token.txt"
      printf '%s' '{"data":[{"name":"other"}]}' > "$1/store.json"
      ${diagnose}
      curl() {
        local out=""
        while (($#)); do
          case "$1" in --output) out="$2"; shift ;; esac
          shift
        done
        cat > "$SCRATCH_DIR/headers"
        printf '%s' '${portwingBody}' > "$out"
        printf 200
      }
      store_poll_diagnose "$1/store.json" fixture
    `,
        "fixture",
        dir,
      ],
      { cwd: root, encoding: "utf8", timeout: 5000 },
    );
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /drydock store held 1 container\(s\) \[other\]/);
    assert.match(result.stdout, verdict);
    assert.equal(readFileSync(join(dir, "headers"), "utf8").trim(), "X-Dd-Agent-Secret: secret");
  });
}
