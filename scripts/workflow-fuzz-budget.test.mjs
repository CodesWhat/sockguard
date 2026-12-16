import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const repoRoot = resolve(import.meta.dirname, "..");

const workflowPaths = [
  ".github/workflows/quality-fuzz-nightly.yml",
  ".github/workflows/quality-fuzz-monthly.yml",
];

function resolveBudgetRunBlock(source) {
  const start = source.indexOf("      - name: Resolve fuzz budget");
  assert.notEqual(start, -1, "Resolve fuzz budget step not found");

  const runStart = source.indexOf("        run: |", start);
  assert.notEqual(runStart, -1, "Resolve fuzz budget run block not found");

  const nextStep = source.indexOf("\n      - name:", runStart + 1);
  assert.notEqual(nextStep, -1, "next workflow step not found");

  return source.slice(runStart, nextStep);
}

describe("quality fuzz workflows", () => {
  for (const workflowPath of workflowPaths) {
    it(`${workflowPath} writes outputs only after fuzz budget validation succeeds`, () => {
      const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
      const lines = resolveBudgetRunBlock(source).split("\n");

      const timeoutLineIndex = lines.findIndex((line) =>
        // biome-ignore lint/suspicious/noTemplateCurlyInString: literal bash from the workflow's own `run:` block, matched as text; no FUZZTIME binding exists here
        line.includes('fuzz_timeout_for_budget "${FUZZTIME}" 600'),
      );
      const firstOutputLineIndex = lines.findIndex((line) => line.includes('>> "$GITHUB_OUTPUT"'));

      assert.notEqual(timeoutLineIndex, -1, "fuzz_timeout_for_budget line not found");
      assert.notEqual(firstOutputLineIndex, -1, "GITHUB_OUTPUT write not found");
      assert.ok(
        firstOutputLineIndex > timeoutLineIndex,
        "GITHUB_OUTPUT writes must come after fuzz_timeout_for_budget",
      );
      assert.match(
        lines[timeoutLineIndex],
        /\|\| exit 1/,
        "fuzz_timeout_for_budget must be guarded before writing GITHUB_OUTPUT",
      );
    });
  }

  it("keeps the nightly per-leg default budget at 8 minutes and lets dispatch ask for more", () => {
    const source = readFileSync(
      resolve(repoRoot, ".github/workflows/quality-fuzz-nightly.yml"),
      "utf8",
    );
    assert.match(source, /^ {8}default: "8m"$/m, "dispatch fuzztime input must default to 8m");
    assert.match(source, /INPUT_FUZZTIME:-8m\}/, "resolve step must fall back to 8m");
    assert.match(source, /description: "Per-fuzzer coverage budget/, "fuzztime input must stay");
  });

  it("caps the nightly matrix so it fits the Free plan's concurrent-job ceiling", () => {
    // 20 concurrent jobs org-wide, and portwing's Deep Fuzz shares this
    // workflow's `30 9 * * *` minute with 7 jobs of its own. Anything admitted
    // over the ceiling is starved and then reclaimed with exit 143, which
    // reads as a fuzz failure but produces no crasher. See the comment on
    // max-parallel in the workflow.
    const source = readFileSync(
      resolve(repoRoot, ".github/workflows/quality-fuzz-nightly.yml"),
      "utf8",
    );

    const cap = source.match(/^ {6}max-parallel: (\d+)$/m);
    assert.ok(cap, "quality-fuzz-nightly.yml must set max-parallel on the fuzz matrix");
    assert.ok(
      Number(cap[1]) <= 8,
      `max-parallel must leave the pool to release PRs and portwing's 7 jobs, got ${cap[1]}`,
    );

    const targets = JSON.parse(
      readFileSync(resolve(repoRoot, ".github/ci-fuzzers-nightly.json"), "utf8"),
    );
    assert.ok(
      targets.length / 2 > Number(cap[1]),
      "the cap only matters while one nightly half is wider than it; drop this test if that stops being true",
    );
  });

  it("keeps the nightly retry budget and cap check tied to the job timeout", () => {
    const source = readFileSync(
      resolve(repoRoot, ".github/workflows/quality-fuzz-nightly.yml"),
      "utf8",
    );
    const jobCap = /^ {4}timeout-minutes: (\d+)$/gm;
    const caps = [...source.matchAll(jobCap)].map((m) => m[1]);
    const envCap = /JOB_TIMEOUT_MINUTES: "(\d+)"/.exec(source);
    assert.ok(envCap, "budget step must pass JOB_TIMEOUT_MINUTES");
    assert.ok(
      caps.includes(envCap[1]),
      "JOB_TIMEOUT_MINUTES must equal the fuzz job timeout-minutes",
    );
    assert.match(
      source,
      /fuzz_check_budget_fits_cap "\$\{FUZZTIME\}" "\$\{JOB_TIMEOUT_MINUTES\}" 600 \|\| exit 1/,
    );
    assert.match(source, /fuzz_retry_budget "\$\{FUZZTIME\}"/);
    assert.match(source, /run_fuzz "\$\{RETRY_FUZZTIME\}" "\$\{RETRY_TIMEOUT\}"/);
    assert.match(source, /Max 55m/);
  });
});
