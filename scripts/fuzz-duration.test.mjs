import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const helperPath = resolve(scriptDir, "fuzz-duration.sh");

function runHelper(command) {
  return spawnSync("bash", ["-c", `source "${helperPath}"; ${command}`], {
    cwd: repoRoot,
    encoding: "utf8",
  });
}

describe("fuzz-duration.sh", () => {
  it("round-trips zero seconds as a Go duration", () => {
    const parsed = runHelper("fuzz_duration_to_seconds 0s");
    assert.equal(parsed.status, 0, parsed.stderr);
    assert.equal(parsed.stdout, "0\n");

    const formatted = runHelper("fuzz_seconds_to_go_duration 0");
    assert.equal(formatted.status, 0, formatted.stderr);
    assert.equal(formatted.stdout, "0s\n");
  });

  it("caps the retry budget at 5m and keeps shorter budgets", () => {
    for (const [budget, want] of [
      ["50m", "5m"],
      ["1h", "5m"],
      ["5m", "5m"],
      ["8m", "5m"],
      ["90s", "1m30s"],
    ]) {
      const r = runHelper(`fuzz_retry_budget ${budget}`);
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.stdout, `${want}\n`, budget);
    }
    assert.notEqual(runHelper("fuzz_retry_budget nope").status, 0);
  });

  it("derives the retry watchdog from the retry budget", () => {
    const r = runHelper('fuzz_timeout_for_budget "$(fuzz_retry_budget 50m)" 600');
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, "15m\n");
  });

  it("computes the largest budget that fits a job cap with its retry", () => {
    // 75m cap: 4500s - 2 x 600s cushion - 300s setup = 3000s, minus a 300s retry.
    assert.equal(runHelper("fuzz_max_budget_seconds_for_cap 75 600").stdout, "2700\n");
    // Small caps where the retry is the whole budget: (cap - 2 x cushion - setup) / 2.
    assert.equal(runHelper("fuzz_max_budget_seconds_for_cap 30 600").stdout, "150\n");
    assert.equal(runHelper("fuzz_max_budget_seconds_for_cap 20 600").stdout, "0\n");
    assert.notEqual(runHelper("fuzz_max_budget_seconds_for_cap x 600").status, 0);
  });

  it("accepts budgets up to the cap limit and rejects the ones past it", () => {
    for (const ok of ["8m", "30m", "45m", "44m59s"]) {
      const r = runHelper(`fuzz_check_budget_fits_cap ${ok} 75 600`);
      assert.equal(r.status, 0, `${ok}: ${r.stderr}`);
    }
    for (const bad of ["45m1s", "50m", "1h"]) {
      const r = runHelper(`fuzz_check_budget_fits_cap ${bad} 75 600`);
      assert.notEqual(r.status, 0, bad);
      assert.match(r.stderr, /^::error::/);
      assert.match(r.stderr, /Maximum allowed: 45m\./);
    }
    assert.notEqual(runHelper("fuzz_check_budget_fits_cap bogus 75 600").status, 0);
  });

  it("keeps attempt 1 plus the retry under the cap for every accepted budget", () => {
    const num = (cmd) => {
      const r = runHelper(cmd);
      assert.equal(r.status, 0, r.stderr);
      return Number(r.stdout);
    };
    const cap = 75 * 60;
    const cushion = 600;
    const setup = num('echo "$FUZZ_SETUP_HEADROOM_SECONDS"');
    const max = num(`fuzz_max_budget_seconds_for_cap 75 ${cushion}`);
    for (const budget of [30, 120, 300, 600, 1800, max]) {
      const retry = num(`fuzz_duration_to_seconds "$(fuzz_retry_budget ${budget}s)"`);
      // attempt 1 + its watchdog cushion, the retry + its watchdog cushion, setup
      assert.ok(budget + cushion + retry + cushion + setup <= cap, `${budget}s`);
    }
    assert.equal(runHelper(`fuzz_check_budget_fits_cap ${max}s 75 ${cushion}`).status, 0);
    const over = runHelper(`fuzz_check_budget_fits_cap ${max + 1}s 75 ${cushion}`);
    assert.notEqual(over.status, 0);
  });
});
