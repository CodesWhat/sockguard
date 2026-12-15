import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const repoRoot = resolve(import.meta.dirname, "..");
const selector = resolve(repoRoot, "scripts", "ci", "select-nightly-half.sh");
const listPath = resolve(repoRoot, ".github", "ci-fuzzers-nightly.json");
const list = JSON.parse(readFileSync(listPath, "utf8"));

const DAY = 86400;

function select(half, now, only) {
  const args = [selector, listPath, half];
  if (now !== undefined) args.push(String(now));
  const env = { ...process.env };
  delete env.FUZZERS_ONLY;
  if (only !== undefined) env.FUZZERS_ONLY = only;
  const result = spawnSync("bash", args, { encoding: "utf8", env });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function names(half, now) {
  const result = select(half, now);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout).map((entry) => entry.name);
}

describe("select-nightly-half.sh", () => {
  it("partitions the full list exactly into halves a and b", () => {
    const all = names("all");
    const a = names("a");
    const b = names("b");

    assert.deepEqual(
      all,
      list.map((entry) => entry.name),
    );
    assert.equal(a.length + b.length, all.length);
    assert.deepEqual(
      a.filter((name) => b.includes(name)),
      [],
      "no target may sit in both halves",
    );
    assert.deepEqual([...a, ...b].sort(), [...all].sort());
    assert.ok(Math.abs(a.length - b.length) <= 1, "halves must stay balanced");
  });

  it("splits by index parity so a new target lands in a half with no other edit", () => {
    assert.deepEqual(
      names("a"),
      list.filter((_, index) => index % 2 === 0).map((entry) => entry.name),
    );
    assert.deepEqual(
      names("b"),
      list.filter((_, index) => index % 2 === 1).map((entry) => entry.name),
    );
  });

  it("alternates halves on consecutive UTC days, including across a month end", () => {
    // 2026-12-31 and 2027-01-01 are consecutive days, both odd by day of month.
    const dec31 = Date.UTC(2026, 11, 31, 9, 30) / 1000;
    const jan01 = Date.UTC(2027, 0, 1, 9, 30) / 1000;
    assert.notDeepEqual(names("auto", dec31), names("auto", jan01));

    for (let day = 0; day < 8; day += 1) {
      const now = Date.UTC(2026, 11, 14, 9, 30) / 1000 + day * DAY;
      const today = names("auto", now);
      const tomorrow = names("auto", now + DAY);
      assert.deepEqual(
        [...today, ...tomorrow].sort(),
        list.map((entry) => entry.name).sort(),
        "two consecutive nights must cover every target",
      );
    }
  });

  it("resolves auto to a for even epoch days and b for odd ones", () => {
    assert.deepEqual(names("auto", 0), names("a"));
    assert.deepEqual(names("auto", DAY), names("b"));
    assert.deepEqual(names("auto", DAY - 1), names("a"));
  });

  it("refuses an unknown half and a malformed clock", () => {
    assert.notEqual(select("c").status, 0);
    assert.notEqual(select("auto", "yesterday").status, 0);
  });

  describe("FUZZERS_ONLY", () => {
    const [first, second, third] = list.map((entry) => entry.name);

    function only(value, half = "all") {
      return select(half, undefined, value);
    }

    it("selects the named fuzzers in list order, ignoring the half", () => {
      for (const half of ["all", "a", "b"]) {
        const result = only(`${third},${first}`, half);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout), [list[0], list[2]]);
      }
    });

    it("trims whitespace and de-duplicates", () => {
      const result = only(`  ${second} , ${first},${second} ,, `);
      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(
        JSON.parse(result.stdout).map((entry) => entry.name),
        [first, second],
      );
    });

    it("splits on newlines as well as commas", () => {
      const result = only(`${first},${second}\n${third}\r\n`);
      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(
        JSON.parse(result.stdout).map((entry) => entry.name),
        [first, second, third],
      );
    });

    it("fails on an unknown name and names it", () => {
      const result = only(`${first},FuzzDoesNotExist`);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /::error::.*FuzzDoesNotExist/);
      assert.equal(result.stdout, "");
    });

    it("fails on an invalid name and names it", () => {
      for (const bad of ["Fuzz-Bad", "NotAFuzzer", "Fuzz", `${first};id`]) {
        const result = only(bad);
        assert.notEqual(result.status, 0, bad);
        assert.match(result.stderr, /::error::.*invalid fuzzer name/);
      }
    });

    it("leaves the selection unchanged when empty or blank", () => {
      for (const blank of ["", "   ", " , "]) {
        const result = only(blank, "a");
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(
          JSON.parse(result.stdout).map((entry) => entry.name),
          names("a"),
        );
      }
    });
  });
});
