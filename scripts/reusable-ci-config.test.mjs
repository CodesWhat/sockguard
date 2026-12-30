import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WORKFLOW = path.join(ROOT, ".github", "workflows", "ci-verify.yml");
const LEFTHOOK = path.join(ROOT, "lefthook.yml");
const SHARED_SHA = "9b49f002479b945204b61cc62c184f318b5de40c";

// Every fixed adapter the reusable go-ci/node-ci jobs invoke by convention
// (./scripts/ci/<name>.sh). Markers are substrings that must survive in the
// script body — enough to catch someone hollowing the script out without
// requiring an exact-text match.
const FIXED_SCRIPTS = new Map([
  ["go-test.sh", ["go test -race", "COVERAGE_MIN", "internal/buildkitproto"]],
  [
    "go-lint.sh",
    [
      /golangci-lint\/v2\/cmd\/golangci-lint@v\d+\.\d+\.\d+ run/u,
      "gofmt -l",
      "GOLANGCI_LINT_CACHE",
    ],
  ],
  [
    "go-release-check.sh",
    [
      /goreleaser\/goreleaser\/v2@v\d+\.\d+\.\d+ /u,
      // `sign` is load-bearing, not cosmetic: the signs: blocks use keyless
      // cosign, which needs an OIDC identity only the tagged release run has.
      // Dropping it back to just "publish" fails this dry-run on any machine
      // that has cosign installed, which includes CI.
      'skip="publish,sign"',
      "command -v syft",
      // biome-ignore lint/suspicious/noTemplateCurlyInString: literal bash from go-release-check.sh, matched as text; no `skip` binding exists here so biome's fix would throw
      'release --snapshot --clean --skip="${skip}"',
    ],
  ],
  ["go-fuzz.sh", ["FUZZER", "PKG", "fuzztime=60s"]],
  // The Qlty adapter is a thin wrapper on purpose: the gate itself lives in
  // scripts/qlty-check-gate.sh so the pre-push hook and CI run the same code.
  ["go-qlty.sh", ["MODULE_DIRECTORY", "./scripts/qlty-check-gate.sh all"]],
  [
    "shellcheck.sh",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: literal bash from shellcheck.sh, matched as text; `scripts[@]` isn't valid in a template literal so biome's fix would not parse
    ["command -v shellcheck", "git ls-files -z '*.sh'", 'shellcheck "${scripts[@]}"'],
  ],
  ["node-lint.sh", ["npm ci", "biome check"]],
  ["node-test.sh", ["npm ci", "npm test"]],
  ["node-build.sh", ["npm ci", "turbo build"]],
]);

// The exact 28-fuzzer inventory currently scheduled in the branch-CI fuzz
// matrix (Tier 1). The list lives in .github/ci-fuzzers.json, which the
// changes job narrows per PR into the go-ci caller's fuzzers-json input —
// never hardcoded inside scripts/ci/go-fuzz.sh, which is caller-agnostic.
const FUZZERS = [
  ["FuzzPathMatch", "./internal/filter/"],
  ["FuzzGlobToRegex", "./internal/filter/"],
  ["FuzzGlobToRegexString", "./internal/filter/"],
  ["FuzzNormalizePath", "./internal/filter/"],
  ["FuzzCompileRule", "./internal/filter/"],
  ["FuzzBuild", "./internal/filter/"],
  ["FuzzContainerCreate", "./internal/filter/"],
  ["FuzzOverLimitForwardsNothingUnapproved", "./internal/filter/"],
  ["FuzzExec", "./internal/filter/"],
  ["FuzzImagePull", "./internal/filter/"],
  ["FuzzVolume", "./internal/filter/"],
  ["FuzzSecret", "./internal/filter/"],
  ["FuzzConfigWrite", "./internal/filter/"],
  ["FuzzService", "./internal/filter/"],
  ["FuzzSwarm", "./internal/filter/"],
  ["FuzzPlugin", "./internal/filter/"],
  ["FuzzNetwork", "./internal/filter/"],
  ["FuzzReadUnaryGRPCMessage", "./internal/buildkitproxy/"],
  ["FuzzControlRefFrame", "./internal/buildkitproxy/"],
  ["FuzzEvaluateGatewayRequest", "./internal/buildkitproxy/"],
  ["FuzzFilterGatewayPong", "./internal/buildkitproxy/"],
  ["FuzzEvaluateGetSecretRequest", "./internal/buildkitproxy/"],
  ["FuzzEvaluateSolveRequest", "./internal/buildkitproxy/"],
  ["FuzzEvaluateStatusRequest", "./internal/buildkitproxy/"],
  ["FuzzRewriteSessionAdvertisement", "./internal/buildkitproxy/"],
  ["FuzzValidateUpgradeRequest", "./internal/buildkitproxy/"],
  ["FuzzFilterControlResponseMessage", "./internal/buildkitproxy/"],
  ["FuzzDecode", "./internal/dockerfilters/"],
  ["FuzzProxyHeadersAndBody", "./internal/proxy/"],
  ["FuzzHijackHeadersAndBody", "./internal/proxy/"],
  ["FuzzPolicyFromEnv", "./internal/cmd/"],
  ["FuzzPathRoutingDifferential", "./internal/differential/"],
  ["FuzzVisibilityFilter", "./internal/visibility/"],
  ["FuzzLibpodPathIdentifiers", "./internal/visibility/"],
  ["FuzzSyntaxFrontendMatchesBuildkit", "./internal/dockerfileinspect/"],
];

// The X1 canary promoted; branch protection now requires only the reusable
// "Go CI / ..." / "Node CI / ..." contexts. These legacy plain-name bridge
// jobs must stay removed.
const RETIRED_BRIDGES = new Map([
  ["legacy-workflow-security", "Workflow Security"],
  ["legacy-goreleaser", "GoReleaser Config"],
  ["legacy-go-lint", "Go Lint"],
  ["legacy-go-test", "Go Test"],
  ["legacy-biome-lint", "Biome Lint"],
  ["legacy-ts-test", "TS Test"],
  ["legacy-build-workspaces", "Build Workspaces"],
]);

const RETIRED_LOCAL_JOBS = [
  "zizmor",
  "goreleaser-check",
  "go-lint",
  "go-test",
  "go-fuzz",
  "ts-lint",
  "ts-test",
  "ts-build",
];

const GO_INPUTS = [
  "module-directory: app",
  "go-version-file: go.mod",
  "go-cache-dependency-path: go.sum",
  "lint-check-name: Go Lint",
  "test-check-name: Go Test",
  "run-workflow-security: true",
  `run-goreleaser: \${{ github.event_name != 'schedule' }}`,
  `run-qlty: \${{ github.event_name != 'schedule' }}`,
  "qlty-egress-policy: audit",
  "workflow-security-egress-policy: audit",
];

const NODE_INPUTS = [
  "node-version: 26",
  "lockfile-path: package-lock.json",
  "lint-check-name: Biome Lint",
  "test-check-name: TS Test",
  "build-check-name: Build Workspaces",
  "run-lint: true",
  "run-test: true",
  "run-build: true",
];

function jobSection(source, jobId) {
  const lines = source.split("\n");
  const start = lines.indexOf(`  ${jobId}:`);
  if (start === -1) return "";
  let end = lines.length;
  for (let index = start + 1; index < lines.length; index += 1) {
    if (/^ {2}[a-z][a-z0-9-]*:$/u.test(lines[index])) {
      end = index;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

function mappingSection(source, mappingName) {
  const lines = source.split("\n");
  const start = lines.indexOf(`    ${mappingName}:`);
  if (start === -1) return "";
  let end = lines.length;
  for (let index = start + 1; index < lines.length; index += 1) {
    if (/^ {4}[a-z][a-z0-9-]*:/u.test(lines[index])) {
      end = index;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

function assertReusableCaller(source) {
  const go = jobSection(source, "go-ci");
  const node = jobSection(source, "node-ci");
  assert.ok(go, "missing go-ci reusable caller");
  assert.ok(node, "missing node-ci reusable caller");

  const goWith = mappingSection(go, "with");
  const nodeWith = mappingSection(node, "with");
  assert.ok(goWith, "go-ci is missing its with mapping");
  assert.ok(nodeWith, "node-ci is missing its with mapping");
  const goWithLines = new Set(goWith.split("\n"));
  const nodeWithLines = new Set(nodeWith.split("\n"));

  assert.match(
    go,
    new RegExp(`uses: CodesWhat/\\.github/\\.github/workflows/go-ci\\.yml@${SHARED_SHA}`),
  );
  assert.match(
    node,
    new RegExp(`uses: CodesWhat/\\.github/\\.github/workflows/node-ci\\.yml@${SHARED_SHA}`),
  );
  assert.doesNotMatch(
    source,
    /CodesWhat\/\.github\/\.github\/workflows\/[^\s@]+@(?![0-9a-f]{40}\b)/u,
  );
  assert.doesNotMatch(source, /secrets:\s*inherit/u);

  for (const input of GO_INPUTS) {
    assert.ok(goWithLines.has(`      ${input}`), `go-ci is missing ${input}`);
  }
  for (const input of NODE_INPUTS) {
    assert.ok(nodeWithLines.has(`      ${input}`), `node-ci is missing ${input}`);
  }

  // go-ci.yml's nested codeql job declares security-events: write
  // regardless of whether run-codeql is set — GitHub validates a called
  // workflow's job-level permissions statically, even for gated-off jobs.
  assert.match(
    go,
    /^ {6}security-events: write$/mu,
    "go-ci caller must grant the nested CodeQL job's statically validated permission",
  );
  assert.doesNotMatch(
    go,
    /run-codeql:\s*true/u,
    "CodeQL must stay local, not routed through go-ci",
  );

  assert.ok(
    jobSection(source, "codeql"),
    "CodeQL must remain local to keep javascript-typescript coverage",
  );
  assert.ok(jobSection(source, "dependency-review"), "dependency review must remain local");
  assert.ok(jobSection(source, "commit-message"), "commit-message must remain local");
  assert.ok(jobSection(source, "docker"), "Docker Build must remain local");

  assert.match(
    go,
    /^ {6}fuzzers-json: \$\{\{ needs\.changes\.outputs\.fuzzers_json \|\| '\[\]' \}\}$/mu,
    "go-ci must take its fuzz list from the changes job",
  );
  assert.deepEqual(
    JSON.parse(fs.readFileSync(path.join(ROOT, ".github", "ci-fuzzers.json"), "utf8")),
    FUZZERS.map(([name, pkg]) => ({ name, pkg })),
  );

  for (const retired of RETIRED_LOCAL_JOBS) {
    assert.equal(jobSection(source, retired), "", `${retired} must move behind a reusable caller`);
  }
}

function assertFixedScripts() {
  for (const [name, markers] of FIXED_SCRIPTS) {
    const scriptPath = path.join(ROOT, "scripts", "ci", name);
    // Open once and reuse the same file descriptor for the stat and the
    // read below, instead of a separate existsSync/statSync check followed
    // by a path-based readFileSync — the latter is a check-then-use race
    // (the file on disk could change between the check and the read).
    let fd;
    try {
      fd = fs.openSync(scriptPath, "r");
    } catch {
      assert.fail(`missing fixed script scripts/ci/${name}`);
    }
    try {
      const stat = fs.fstatSync(fd);
      assert.ok((stat.mode & 0o111) !== 0, `scripts/ci/${name} must be executable`);
      const source = fs.readFileSync(fd, "utf8");
      assert.match(source, /^#!\/usr\/bin\/env bash\nset -euo pipefail\n/u);
      for (const marker of markers) {
        const found = marker instanceof RegExp ? marker.test(source) : source.includes(marker);
        assert.ok(found, `scripts/ci/${name} is missing ${marker}`);
      }
      assert.doesNotMatch(source, /\beval\b/u, `scripts/ci/${name} must not evaluate caller text`);
    } finally {
      fs.closeSync(fd);
    }
  }

  const fuzzScript = fs.readFileSync(path.join(ROOT, "scripts", "ci", "go-fuzz.sh"), "utf8");
  for (const [name] of FUZZERS) {
    assert.ok(!fuzzScript.includes(name), `${name} belongs in the caller, not the fixed runner`);
  }
}

function assertBridgesAbsent(source) {
  for (const [jobId, checkName] of RETIRED_BRIDGES) {
    assert.equal(jobSection(source, jobId), "", `${jobId} bridge job must stay removed`);
    const escaped = checkName.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
    assert.doesNotMatch(
      source,
      new RegExp(`^[ \\t]*name:\\s*["']?${escaped}["']?\\s*$`, "mu"),
      `workflow must not report the retired "${checkName}" context`,
    );
  }
}

function assertReleaseBranchTriggers(source) {
  assert.match(
    source,
    /^ {2}push:\n {4}branches: \[main, 'dev\/\*', 'maintenance\/\*', 'release\/\*'\]$/mu,
    "CI must run after merges to release branches so release-cut can verify the exact tag target SHA",
  );
  assert.match(
    source,
    /^ {2}pull_request:\n {4}branches: \[main, 'dev\/\*', 'maintenance\/\*'\]$/mu,
    "CI must run on pull requests into every protected integration branch family",
  );
}

test("sockguard calls the reusable workflows at the frozen organization SHA", () => {
  assertReusableCaller(fs.readFileSync(WORKFLOW, "utf8"));
});

test("required go-ci and node-ci inputs must be exact YAML lines", () => {
  const source = fs.readFileSync(WORKFLOW, "utf8");
  for (const [jobId, inputs] of [
    ["go-ci", GO_INPUTS],
    ["node-ci", NODE_INPUTS],
  ]) {
    for (const input of inputs) {
      assert.throws(() =>
        assertReusableCaller(source.replace(`      ${input}`, `      # ${input}`)),
      );
      assert.throws(() =>
        assertReusableCaller(source.replace(`      ${input}`, `      decoy-${input}`)),
      );
      const job = jobSection(source, jobId);
      const blockScalarDecoy = job
        .replace(`      ${input}\n`, "")
        .replace("    with:\n", `    decoy: |-\n      ${input}\n    with:\n`);
      assert.throws(() => assertReusableCaller(source.replace(job, blockScalarDecoy)));
    }
  }
});

test("reusable jobs invoke fixed repository-owned scripts", () => {
  assertFixedScripts();
});

test("the local lint and release gates use the same isolated fixed adapters", () => {
  const lefthook = fs.readFileSync(LEFTHOOK, "utf8");
  assert.match(lefthook, /^ {4}go-lint:\n {6}run: \.\/scripts\/ci\/go-lint\.sh$/mu);
  assert.match(
    lefthook,
    /^ {4}goreleaser-snapshot:\n {6}run: \.\/scripts\/ci\/go-release-check\.sh$/mu,
  );
  assert.doesNotMatch(lefthook, /^ {6}run: golangci-lint run$/mu);
});

function prePushPriorities(lefthook) {
  const section = lefthook.slice(lefthook.indexOf("\npre-push:"));
  const priorities = new Map();
  let command = null;
  for (const line of section.split("\n")) {
    const name = line.match(/^ {4}([a-z][a-z0-9-]*):$/u);
    if (name) command = name[1];
    const priority = line.match(/^ {6}priority: (\d+)$/u);
    if (priority && command) priorities.set(command, Number(priority[1]));
  }
  return priorities;
}

test("the repository-run Qlty gate is wired into CI, the pre-push hook, and one shared script", () => {
  // "Go CI / Qlty Check" is the enforced gate. It is not the Qlty Cloud
  // GitHub App's `qlty check` status, which errors organization-wide on
  // billing minutes and must never become a required context.
  const gatePath = path.join(ROOT, "scripts", "qlty-check-gate.sh");
  const gate = fs.readFileSync(gatePath, "utf8");
  assert.ok(
    (fs.statSync(gatePath).mode & 0o111) !== 0,
    "scripts/qlty-check-gate.sh must be executable",
  );
  assert.match(gate, /^#!\/usr\/bin\/env bash\nset -euo pipefail\n/u);
  assert.ok(gate.includes("qlty check --no-progress"), "the gate must run the Qlty CLI");
  assert.ok(gate.includes("cmd+=(--all)"), "the gate must support a whole-repository run");
  assert.ok(
    gate.includes("command -v qlty"),
    "a missing qlty CLI must fail with an install hint, not be skipped",
  );

  // The CI adapter must delegate to that same script rather than reimplement
  // the gate, so the local hook and the hosted job can never drift.
  const adapter = fs.readFileSync(path.join(ROOT, "scripts", "ci", "go-qlty.sh"), "utf8");
  assert.ok(adapter.includes("./scripts/qlty-check-gate.sh all"));

  const lefthook = fs.readFileSync(LEFTHOOK, "utf8");
  assert.match(lefthook, /^ {4}qlty:\n {6}run: \.\/scripts\/qlty-check-gate\.sh all$/mu);

  const priorities = prePushPriorities(lefthook);
  assert.equal(
    new Set(priorities.values()).size,
    priorities.size,
    "every pre-push command needs a distinct priority or the piped order is ambiguous",
  );
  assert.ok(
    priorities.get("go-lint") < priorities.get("qlty"),
    "qlty runs after go-lint, matching the portwing gate order",
  );
  assert.ok(
    priorities.get("qlty") < priorities.get("go-test"),
    "qlty runs before go-test, matching the portwing gate order",
  );
});

function workflowFiles() {
  const dir = path.join(ROOT, ".github", "workflows");
  return fs
    .readdirSync(dir)
    .filter((name) => name.endsWith(".yml"))
    .sort();
}

const BLOCK_MODE_WORKFLOWS = ["release-cut.yml", "release-from-tag.yml"];
const HARDEN_RUNNER_USES = /^(\s*)(?:-\s+)?uses:\s*step-security\/harden-runner@/u;
const ENDPOINT_TOKEN = /^[A-Za-z0-9*.-]+:\d+$/u;

function indentOf(line) {
  return line.length - line.trimStart().length;
}

// Returns one violation string per problem found in any harden-runner step of
// a release workflow. Each step is checked on its own, so a good step cannot
// vouch for a bad one. Parsed by indentation; the workflows use no anchors or
// flow-style maps for these steps.
function releaseHardenRunnerViolations(yamlText) {
  const lines = yamlText.split("\n").filter((line) => !/^\s*#/u.test(line));
  const violations = [];
  let steps = 0;
  lines.forEach((line, i) => {
    const m = HARDEN_RUNNER_USES.exec(line);
    if (!m) return;
    steps += 1;
    const label = `harden-runner step ${steps} (line ${i + 1} of comment-stripped source)`;
    const keyIndent = indentOf(line) + (/^\s*-\s/u.test(line) ? 2 : 0);
    const body = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      if (lines[j].trim() === "") continue;
      if (indentOf(lines[j]) < keyIndent) break;
      body.push(lines[j]);
    }
    const withAt = body.findIndex((l) => indentOf(l) === keyIndent && /^\s*with:\s*$/u.test(l));
    if (withAt === -1) {
      violations.push(`${label}: no with: block`);
      return;
    }
    const withLines = [];
    for (let j = withAt + 1; j < body.length && indentOf(body[j]) > keyIndent; j += 1) {
      withLines.push(body[j]);
    }
    const childIndent = withLines.length ? indentOf(withLines[0]) : keyIndent + 2;
    const children = withLines.filter((l) => indentOf(l) === childIndent);
    if (!children.some((l) => /^\s*egress-policy:\s*block\s*$/u.test(l))) {
      violations.push(`${label}: egress-policy must be block`);
    }
    const epAt = withLines.findIndex(
      (l) => /^\s*allowed-endpoints:/u.test(l) && indentOf(l) === childIndent,
    );
    if (epAt === -1) {
      violations.push(`${label}: missing allowed-endpoints`);
      return;
    }
    const value = withLines[epAt].replace(/^\s*allowed-endpoints:/u, "").trim();
    const scalar = /^[>|][-+]?$/u.test(value);
    const parts = scalar ? [] : [value];
    if (scalar) {
      for (let j = epAt + 1; j < withLines.length && indentOf(withLines[j]) > childIndent; j += 1) {
        parts.push(withLines[j]);
      }
    }
    const tokens = parts.join(" ").split(/\s+/u).filter(Boolean);
    if (!tokens.some((t) => ENDPOINT_TOKEN.test(t))) {
      violations.push(`${label}: allowed-endpoints needs at least one host:port`);
    }
  });
  if (steps === 0) violations.push("no harden-runner steps found");
  return violations;
}

const RETRIED_STEP_USES =
  /^\s*uses:\s*(actions\/checkout|docker\/setup-buildx-action|docker\/setup-qemu-action|actions\/upload-artifact|actions\/download-artifact)@/u;

// Splits a workflow into jobs (children of the top-level `jobs:` key), then
// each job into steps by indentation. `steps.<id>` is scoped per job, so the
// first-attempt/retry matching runs inside one job at a time.
function retryJobs(yamlText) {
  const lines = yamlText.split("\n").filter((line) => !/^\s*#/u.test(line));
  const jobs = [];
  let inJobs = false;
  let job = null;
  for (const line of lines) {
    if (/^jobs:\s*$/u.test(line)) {
      inJobs = true;
      continue;
    }
    if (!inJobs) continue;
    if (line.trim() !== "" && indentOf(line) === 0) {
      inJobs = false;
      job = null;
      continue;
    }
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/u.exec(line);
    if (m) {
      job = { name: m[1], lines: [] };
      jobs.push(job);
    } else if (job) {
      job.lines.push(line);
    }
  }
  // A bare steps fragment (no `jobs:` key) is checked as one anonymous job.
  if (jobs.length === 0) jobs.push({ name: "(no jobs)", lines });
  return jobs;
}

function releaseRetryViolations(yamlText) {
  const jobs = retryJobs(yamlText);
  const violations = [];
  let retried = 0;
  for (const j of jobs) {
    const found = jobRetryViolations(j.lines);
    retried += found.retried;
    for (const v of found.violations) violations.push(`job ${j.name}: ${v}`);
  }
  if (retried === 0) violations.push("no retried checkout, Buildx, upload or download steps found");
  return violations;
}

function jobRetryViolations(lines) {
  const steps = [];
  let current = null;
  for (const line of lines) {
    if (/^\s*-\s+\S/u.test(line) && indentOf(line) === 6) {
      current = { lines: [line] };
      steps.push(current);
    } else if (current && (line.trim() === "" || indentOf(line) > 6)) {
      current.lines.push(line);
    } else {
      current = null;
    }
  }
  const field = (step, key) =>
    step.lines
      .filter((l) => indentOf(l.replace(/^(\s*)-\s/u, "$1  ")) === 8)
      .map((l) => l.replace(/^\s*(?:-\s+)?/u, ""))
      .find((l) => l.startsWith(`${key}:`))
      ?.slice(key.length + 1)
      .trim();
  const violations = [];
  const targets = [];
  steps.forEach((step, i) => {
    const usesLine = step.lines.find((l) => RETRIED_STEP_USES.test(l));
    if (!usesLine) return;
    targets.push({
      i,
      step,
      uses: usesLine.trim(),
      id: field(step, "id"),
      cond: field(step, "if"),
      coe: field(step, "continue-on-error"),
      label: `step ${i + 1} (${field(step, "name")})`,
    });
  });
  const claimed = new Set();
  let chains = 0;
  for (const first of targets) {
    if (first.cond !== undefined || !first.id || first.coe !== "true") continue;
    claimed.add(first);
    const second = targets.find(
      (t) => t.i > first.i && t.cond === `steps.${first.id}.outcome == 'failure'`,
    );
    if (!second) {
      violations.push(`${first.label}: no second attempt guarded by steps.${first.id}.outcome`);
      continue;
    }
    claimed.add(second);
    const hasWait = (from, to, guard, seconds) =>
      steps.some(
        (w, wi) =>
          wi > from.i &&
          wi < to.i &&
          field(w, "if") === guard &&
          field(w, "run") === `sleep ${seconds}`,
      );
    let waitsOk = true;
    if (!hasWait(first, second, `steps.${first.id}.outcome == 'failure'`, 30)) {
      violations.push(
        `${first.label}: missing 'sleep 30' step between attempt 1 and 2 guarded by steps.${first.id}.outcome`,
      );
      waitsOk = false;
    }
    if (!second.id || second.coe !== "true") {
      violations.push(`${second.label}: second attempt needs an id and continue-on-error: true`);
      continue;
    }
    const finalGuard = `steps.${first.id}.outcome == 'failure' && steps.${second.id}.outcome == 'failure'`;
    const third = targets.find((t) => t.i > second.i && t.cond === finalGuard);
    if (!third) {
      violations.push(`${first.label}: no third attempt guarded by both failed attempts`);
      continue;
    }
    claimed.add(third);
    let ok = waitsOk;
    if (
      !hasWait(
        second,
        third,
        `steps.${first.id}.outcome == 'failure' && steps.${second.id}.outcome == 'failure'`,
        60,
      )
    ) {
      violations.push(
        `${first.label}: missing 'sleep 60' step between attempt 2 and 3 guarded by both failed attempts`,
      );
      ok = false;
    }
    if (third.coe !== undefined) {
      violations.push(`${third.label}: final attempt must not set continue-on-error`);
      ok = false;
    }
    if (second.uses !== first.uses || third.uses !== first.uses) {
      violations.push(`${first.label}: all three attempts must use the same pinned action`);
      ok = false;
    }
    if (/actions\/upload-artifact@/u.test(first.uses)) {
      for (const retry of [second, third]) {
        if (!retry.step.lines.some((l) => l.trim() === "overwrite: true")) {
          violations.push(`${retry.label}: upload retry needs overwrite: true`);
          ok = false;
        }
      }
    }
    if (ok) chains += 1;
  }
  for (const t of targets) {
    if (claimed.has(t)) continue;
    violations.push(`${t.label}: not part of a complete three-attempt retry chain`);
  }
  return { violations, retried: chains };
}

// Builds one three-attempt chain for the fixtures below. `omit` drops the
// final attempt; `noOverwrite` leaves overwrite: true off the upload retries.
function chainFixture(
  action,
  base,
  {
    omit = false,
    noOverwrite = false,
    wait1 = "sleep 30",
    wait2 = "sleep 60",
    waitOrder = "",
  } = {},
) {
  const uses = `        uses: ${action}@abc\n`;
  const ow =
    action.includes("upload-artifact") && !noOverwrite
      ? "        with:\n          overwrite: true\n"
      : "";
  const g1 = `steps.${base}.outcome == 'failure'`;
  const g2 = `${g1} && steps.${base}_retry.outcome == 'failure'`;
  const wait = (guard, run) =>
    run === null ? "" : `      - name: Wait\n        if: ${guard}\n        run: ${run}\n`;
  const first = `      - name: A\n        id: ${base}\n        continue-on-error: true\n${uses}`;
  const second = `      - name: A (retry)\n        id: ${base}_retry\n        if: ${g1}\n        continue-on-error: true\n${uses}${ow}`;
  const third = `      - name: A (final retry)\n        id: ${base}_final\n        if: ${g2}\n${uses}${ow}`;
  const w1 = wait(waitOrder === "w1-guard" ? g2 : g1, wait1);
  const w2 = wait(waitOrder === "w2-guard" ? g1 : g2, wait2);
  if (waitOrder === "w1-after") return first + second + w1 + w2 + (omit ? "" : third);
  return first + w1 + second + w2 + (omit ? "" : third);
}

test("release workflows retry network steps three times after 30 s and 60 s waits", () => {
  const dir = path.join(ROOT, ".github", "workflows");
  for (const name of BLOCK_MODE_WORKFLOWS) {
    const raw = fs.readFileSync(path.join(dir, name), "utf8");
    assert.deepEqual(releaseRetryViolations(raw), [], `${name} retried steps`);
  }
  const bad = "    steps:\n      - name: Checkout\n        uses: actions/checkout@abc\n";
  assert.equal(releaseRetryViolations(bad).length, 2);
});

test("release retry chains must be complete", () => {
  const wrap = (body) => `on: push\njobs:\n  one:\n    steps:\n${body}`;
  assert.deepEqual(releaseRetryViolations(wrap(chainFixture("actions/checkout", "checkout"))), []);
  const two = releaseRetryViolations(
    wrap(chainFixture("actions/checkout", "checkout", { omit: true })),
  );
  assert.ok(
    two.some((v) => /no third attempt/u.test(v)),
    two.join("\n"),
  );
  assert.deepEqual(
    releaseRetryViolations(wrap(chainFixture("actions/upload-artifact", "upload"))),
    [],
  );
  const noOverwrite = releaseRetryViolations(
    wrap(chainFixture("actions/upload-artifact", "upload", { noOverwrite: true })),
  );
  assert.equal(noOverwrite.filter((v) => /needs overwrite: true/u.test(v)).length, 2);
  const download = releaseRetryViolations(
    wrap("      - name: Download\n        uses: actions/download-artifact@abc\n"),
  );
  assert.ok(
    download.some((v) => /not part of a complete/u.test(v)),
    download.join("\n"),
  );
  assert.deepEqual(
    releaseRetryViolations(wrap(chainFixture("actions/download-artifact", "dl"))),
    [],
  );
  assert.deepEqual(
    releaseRetryViolations(wrap(chainFixture("docker/setup-buildx-action", "buildx"))),
    [],
  );
});

test("release retry chains must have the 30 s and 60 s waits", () => {
  const wrap = (body) => `on: push\njobs:\n  one:\n    steps:\n${body}`;
  const check = (opts) =>
    releaseRetryViolations(wrap(chainFixture("actions/checkout", "checkout", opts)));
  assert.deepEqual(check({}), []);
  assert.ok(check({ wait1: null }).some((v) => /missing 'sleep 30'/u.test(v)));
  assert.ok(check({ wait2: null }).some((v) => /missing 'sleep 60'/u.test(v)));
  assert.ok(check({ wait1: "sleep 5" }).some((v) => /missing 'sleep 30'/u.test(v)));
  assert.ok(check({ wait2: "sleep 5" }).some((v) => /missing 'sleep 60'/u.test(v)));
  assert.ok(check({ waitOrder: "w1-guard" }).some((v) => /missing 'sleep 30'/u.test(v)));
  assert.ok(check({ waitOrder: "w2-guard" }).some((v) => /missing 'sleep 60'/u.test(v)));
  assert.ok(check({ waitOrder: "w1-after" }).some((v) => /missing 'sleep 30'/u.test(v)));
});

test("release workflow jobs leave at least half their timeout after retry waits", () => {
  const dir = path.join(ROOT, ".github", "workflows");
  for (const name of BLOCK_MODE_WORKFLOWS) {
    const raw = fs.readFileSync(path.join(dir, name), "utf8");
    for (const j of retryJobs(raw)) {
      const chains = jobRetryViolations(j.lines).retried;
      const m = /^ {4}timeout-minutes:\s*(\d+)/mu.exec(j.lines.join("\n"));
      const minutes = m ? Number(m[1]) : 360;
      assert.ok(
        minutes * 60 >= 2 * (90 * chains),
        `${name} job ${j.name}: ${chains} chains need ${90 * chains} s of waits, timeout is ${minutes} min`,
      );
    }
  }
});

test("release retry matching is scoped per job", () => {
  const full = chainFixture("actions/checkout", "checkout");
  const partial = chainFixture("actions/checkout", "checkout", { omit: true });
  const wf = `on: push\njobs:\n  one:\n    steps:\n${partial}  two:\n    steps:\n${full}`;
  const found = releaseRetryViolations(wf);
  assert.equal(found.length, 1);
  assert.match(found[0], /^job one: .*no third attempt/u);
  const both = `on: push\njobs:\n  one:\n    steps:\n${full}  two:\n    steps:\n${full}`;
  assert.deepEqual(releaseRetryViolations(both), []);
});

const HR = "step-security/harden-runner@abc  # v2";

// Splits a workflow into { id, text } per job (children of the top-level
// `jobs:` key) by indentation, comments stripped. `header` is everything
// before `jobs:`, so a workflow-level permissions block can be inspected.
function splitJobs(yamlText) {
  const lines = yamlText.split("\n").filter((line) => !/^\s*#/u.test(line));
  const jobsAt = lines.findIndex((l) => /^jobs:\s*$/u.test(l));
  if (jobsAt === -1) return { header: lines.join("\n"), jobs: [] };
  const jobs = [];
  for (let i = jobsAt + 1; i < lines.length; i += 1) {
    if (lines[i].trim() === "") continue;
    if (indentOf(lines[i]) === 0) break;
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/u.exec(lines[i]);
    if (m) jobs.push({ id: m[1], lines: [] });
    else if (jobs.length) jobs.at(-1).lines.push(lines[i]);
  }
  return {
    header: lines.slice(0, jobsAt).join("\n"),
    jobs: jobs.map((j) => ({ id: j.id, text: j.lines.join("\n") })),
  };
}

const WRITE_PERMISSION = /^\s*contents:\s*write\b/mu;
const PERSISTED_CREDENTIAL = /^\s*persist-credentials:\s*true\b/mu;

// Block mode is for jobs that can write: a contents: write permission (job or
// workflow level) or a checkout that persists its credential. Every
// harden-runner step in such a job must be block with an allow list; any other
// job must not carry block or an allow list (DEP-19). Returns violations.
function hardenRunnerPolicyViolations(yamlText) {
  const { header, jobs } = splitJobs(yamlText);
  const workflowWrite = WRITE_PERMISSION.test(header);
  const violations = [];
  for (const job of jobs) {
    // A caller of a reusable workflow has no steps here; its harden-runner
    // steps live in the called workflow.
    if (/^ {4}uses:/mu.test(job.text)) continue;
    const writes =
      workflowWrite || WRITE_PERMISSION.test(job.text) || PERSISTED_CREDENTIAL.test(job.text);
    if (writes) {
      for (const v of releaseHardenRunnerViolations(job.text)) {
        violations.push(`job ${job.id} holds a write credential: ${v}`);
      }
    } else if (/egress-policy: block/u.test(job.text) || /allowed-endpoints:/u.test(job.text)) {
      violations.push(
        `job ${job.id} is read-only and must run harden-runner in audit mode (DEP-19)`,
      );
    }
  }
  return violations;
}

test("harden-runner block mode is kept on write-credential jobs only, with an allow list", () => {
  const dir = path.join(ROOT, ".github", "workflows");
  for (const name of workflowFiles()) {
    const raw = fs.readFileSync(path.join(dir, name), "utf8");
    if (BLOCK_MODE_WORKFLOWS.includes(name)) {
      assert.deepEqual(releaseHardenRunnerViolations(raw), [], `${name} harden-runner steps`);
      continue;
    }
    assert.deepEqual(hardenRunnerPolicyViolations(raw), [], `${name} harden-runner policy`);
  }
});

test("the harden-runner policy follows the write credential, not the workflow name", () => {
  const job = (id, perms, persist, mode, allow) =>
    [
      `  ${id}:`,
      "    runs-on: ubuntu-latest",
      ...(perms ? ["    permissions:", `      contents: ${perms}`] : []),
      "    steps:",
      "      - name: Harden Runner",
      `        uses: ${HR}`,
      "        with:",
      `          egress-policy: ${mode}`,
      ...(allow ? ["          allowed-endpoints: >", "            github.com:443"] : []),
      "      - uses: actions/checkout@abc",
      "        with:",
      `          persist-credentials: ${persist}`,
    ].join("\n");
  const wf = (...jobs) => `on: push\njobs:\n${jobs.join("\n")}\n`;

  // write job in block mode with a list, read-only job in audit: clean
  assert.deepEqual(
    hardenRunnerPolicyViolations(
      wf(
        job("badge", "write", "false", "block", true),
        job("scan", "read", "false", "audit", false),
      ),
    ),
    [],
  );
  // a persisted checkout credential counts as a write job even without the permission
  assert.deepEqual(
    hardenRunnerPolicyViolations(wf(job("push", "read", "true", "block", true))),
    [],
  );
  // write job left in audit mode
  const audit = hardenRunnerPolicyViolations(wf(job("badge", "write", "false", "audit", false)));
  assert.equal(audit.length, 2);
  assert.match(audit[0], /job badge .*egress-policy must be block/u);
  // write job in block mode without an allow list
  const noList = hardenRunnerPolicyViolations(wf(job("badge", "write", "false", "block", false)));
  assert.equal(noList.length, 1);
  assert.match(noList[0], /missing allowed-endpoints/u);
  // read-only job in block mode
  const readBlock = hardenRunnerPolicyViolations(wf(job("scan", "read", "false", "block", true)));
  assert.equal(readBlock.length, 1);
  assert.match(readBlock[0], /job scan is read-only/u);
});

const goodStep = (name) =>
  [
    `      - name: ${name}`,
    `        uses: ${HR}`,
    "        with:",
    "          egress-policy: block",
    "          allowed-endpoints: >",
    "            github.com:443",
    "            *.actions.githubusercontent.com:443",
  ].join("\n");

test("release harden-runner checker accepts good steps and rejects bad ones", () => {
  assert.deepEqual(releaseHardenRunnerViolations(`${goodStep("one")}\n\n${goodStep("two")}\n`), []);

  // (a) second step in audit mode
  const audit = goodStep("two").replace("egress-policy: block", "egress-policy: audit");
  const a = releaseHardenRunnerViolations(`${goodStep("one")}\n${audit}\n`);
  assert.equal(a.length, 1);
  assert.match(a[0], /step 2.*egress-policy must be block/u);

  // (b) empty block scalar followed directly by the next key, same or lower indent
  for (const next of ["          other-key: value", "        env:\n          A: b:1"]) {
    const empty = [
      `      - uses: ${HR}`,
      "        with:",
      "          egress-policy: block",
      "          allowed-endpoints: >",
      next,
    ].join("\n");
    const b = releaseHardenRunnerViolations(empty);
    assert.equal(b.length, 1, next);
    assert.match(b[0], /host:port/u);
  }

  // (c) block mode with no allowed-endpoints
  const noList = [
    `      - uses: ${HR}`,
    "        with:",
    "          egress-policy: block",
    "      - name: next",
    "        run: echo hi:80",
  ].join("\n");
  const c = releaseHardenRunnerViolations(noList);
  assert.equal(c.length, 1);
  assert.match(c[0], /missing allowed-endpoints/u);

  // no harden-runner steps at all fails loudly
  assert.deepEqual(releaseHardenRunnerViolations("steps: []\n"), ["no harden-runner steps found"]);
});

// Quay redirects blob downloads to S3 on some runners, so a job that may reach
// cdn01.quay.io has to allow that host too, or cosign finds no signatures.
test("every allowlist with Quay's CDN also has Quay's S3 blob redirect host", () => {
  const dir = path.join(ROOT, ".github", "workflows");
  const found = [];
  for (const name of workflowFiles()) {
    const { jobs } = splitJobs(fs.readFileSync(path.join(dir, name), "utf8"));
    for (const job of jobs) {
      if (!/^\s*cdn01\.quay\.io:443\s*$/mu.test(job.text)) continue;
      found.push(`${name}:${job.id}`);
      assert.match(
        job.text,
        /^\s*s3\.us-east-1\.amazonaws\.com:443\s*$/mu,
        `${name} job ${job.id} allows cdn01.quay.io but not s3.us-east-1.amazonaws.com`,
      );
    }
  }
  for (const id of ["release", "verify-published"]) {
    assert.ok(found.includes(`release-from-tag.yml:${id}`), `${id} job not checked`);
  }
});

test("retired X1 bridge jobs must not be reintroduced", () => {
  assertBridgesAbsent(fs.readFileSync(WORKFLOW, "utf8"));
});

test("retired local job ids stay retired", () => {
  const source = fs.readFileSync(WORKFLOW, "utf8");
  for (const jobId of RETIRED_LOCAL_JOBS) {
    assert.equal(jobSection(source, jobId), "", `${jobId} must stay removed`);
  }
});

test("development and maintenance release branches run exact-SHA CI", () => {
  const source = fs.readFileSync(WORKFLOW, "utf8");
  assertReleaseBranchTriggers(source);
  assert.throws(() => assertReleaseBranchTriggers(source.replaceAll("'dev/*', ", "")));
  assert.throws(() => assertReleaseBranchTriggers(source.replaceAll("'maintenance/*', ", "")));
});

test("the contract rejects a moving reusable ref, a dropped permission, and a reintroduced bridge", () => {
  const source = fs.readFileSync(WORKFLOW, "utf8");
  assert.throws(() => assertReusableCaller(source.replaceAll(SHARED_SHA, "main")));

  const goJob = jobSection(source, "go-ci");
  const droppedPermission = goJob.replace("      security-events: write\n", "");
  assert.throws(() => assertReusableCaller(source.replace(goJob, droppedPermission)));

  const reintroducedRetiredJob = [
    "  go-lint:",
    '    name: "Go Lint"',
    "    runs-on: ubuntu-latest",
    "",
    "",
  ].join("\n");
  assert.throws(
    () => assertReusableCaller(source.replace("  codeql:", `${reintroducedRetiredJob}  codeql:`)),
    /go-lint must move behind a reusable caller/u,
  );

  const reintroducedBridge = [
    "  legacy-go-test:",
    '    name: "Go Test"',
    "    needs: go-ci",
    "    runs-on: ubuntu-latest",
    "",
    "",
  ].join("\n");
  assert.throws(
    () => assertBridgesAbsent(source.replace("  codeql:", `${reintroducedBridge}  codeql:`)),
    /legacy-go-test bridge job must stay removed/u,
  );

  const renamedUnquotedBridge = [
    "  shadow-go-test:",
    "    name: Go Test",
    "    needs: go-ci",
    "    runs-on: ubuntu-latest",
    "",
    "",
  ].join("\n");
  assert.throws(
    () => assertBridgesAbsent(source.replace("  codeql:", `${renamedUnquotedBridge}  codeql:`)),
    /must not report the retired "Go Test" context/u,
  );
});

// REL-19: Rekor answers 409 when cosign signs the same repository@digest
// twice, so the publisher signs and verifies each repository once, not each tag.
function stepRunScript(yamlText, stepName) {
  const lines = yamlText.split("\n");
  const at = lines.findIndex((l) => l.trim() === `- name: ${stepName}`);
  assert.notEqual(at, -1, `step ${stepName} not found`);
  const runAt = lines.findIndex((l, i) => i > at && l.trim() === "run: |");
  assert.notEqual(runAt, -1, `${stepName} has no run block`);
  const body = [];
  for (let i = runAt + 1; i < lines.length; i += 1) {
    if (lines[i].trim() !== "" && indentOf(lines[i]) <= indentOf(lines[runAt])) break;
    body.push(lines[i]);
  }
  return body.join("\n");
}

test("release publisher signs and verifies each image repository once with its own signed claim", () => {
  const raw = fs.readFileSync(
    path.join(ROOT, ".github", "workflows", "release-from-tag.yml"),
    "utf8",
  );
  const digest = `sha256:${"a".repeat(64)}`;
  const tags = [
    "ghcr.io/codeswhat/sockguard:2.3.3",
    "ghcr.io/codeswhat/sockguard:2.3",
    "ghcr.io/codeswhat/sockguard:2",
    "ghcr.io/codeswhat/sockguard:latest",
    "ghcr.io/codeswhat/sockguard:latest",
    "docker.io/codeswhat/sockguard:2.3.3",
    "docker.io/codeswhat/sockguard:latest",
    "docker.io/codeswhat/sockguard:latest",
    "quay.io/codeswhat/sockguard:2.3.3",
    "quay.io/codeswhat/sockguard:latest",
    "localhost:5000/codeswhat/sockguard:1.0",
  ].join("\n");
  const expected = [
    `ghcr.io/codeswhat/sockguard@${digest}`,
    `docker.io/codeswhat/sockguard@${digest}`,
    `quay.io/codeswhat/sockguard@${digest}`,
    `localhost:5000/codeswhat/sockguard@${digest}`,
  ];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rel19-"));
  try {
    const bin = path.join(tmp, "bin");
    fs.mkdirSync(bin);
    const record = path.join(tmp, "calls.txt");
    fs.writeFileSync(
      path.join(bin, "cosign"),
      `#!/usr/bin/env bash\n{ printf '%s\\t' "$@"; printf '\\n'; } >> "${record}"\n`,
      { mode: 0o755 },
    );
    fs.writeFileSync(path.join(bin, "sleep"), "#!/usr/bin/env bash\nexit 0\n", { mode: 0o755 });
    for (const [step, mode] of [
      ["Sign container images", "sign"],
      ["Verify container image signatures", "verify"],
    ]) {
      fs.rmSync(record, { force: true });
      const script = path.join(tmp, `${mode}.sh`);
      fs.writeFileSync(script, stepRunScript(raw, step));
      const result = spawnSync("bash", [script], {
        encoding: "utf8",
        env: {
          PATH: `${bin}:${process.env.PATH}`,
          DIGEST: digest,
          TAGS: tags,
          GITHUB_REPOSITORY: "CodesWhat/sockguard",
        },
      });
      assert.equal(result.status, 0, `${step}: ${result.stderr}`);
      const calls = fs
        .readFileSync(record, "utf8")
        .trim()
        .split("\n")
        .map((line) => line.trimEnd().split("\t"));
      if (mode === "sign") {
        assert.deepEqual(
          calls,
          expected.map((ref) => [
            "sign",
            "--yes",
            "-a",
            `docker-reference=${ref.split("@")[0]}`,
            ref,
          ]),
        );
      } else {
        assert.deepEqual(
          calls.map((args) => args.at(-1)),
          expected,
        );
        assert.ok(calls.every(([command]) => command === "verify"));
      }
    }
    // A transient failure on the second repository must only retry that repository.
    const flaky = path.join(tmp, "flaky-bin");
    fs.mkdirSync(flaky);
    const delays = path.join(tmp, "delays.txt");
    fs.writeFileSync(
      path.join(flaky, "sleep"),
      `#!/usr/bin/env bash\nprintf '%s\\n' "$1" >> "${delays}"\n`,
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(flaky, "cosign"),
      [
        "#!/usr/bin/env bash",
        `printf '%s\\n' "$5" >> "${record}"`,
        'if [ "$5" = "$FAKE_COSIGN_FAIL_REF" ]; then',
        `  n=$(grep -cFx -- "$5" "${record}")`,
        '  if [ "$n" -le "$FAKE_COSIGN_FAIL_SIGNS" ]; then exit 1; fi',
        "fi",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    const [firstRef, flakyRef, ...remainingRefs] = expected;
    for (const [fails, wantStatus, wantRefs, wantDelays] of [
      [1, 0, [firstRef, flakyRef, flakyRef, ...remainingRefs], ["30"]],
      [3, 1, [firstRef, flakyRef, flakyRef, flakyRef], ["30", "60"]],
    ]) {
      fs.rmSync(record, { force: true });
      fs.rmSync(delays, { force: true });
      const result = spawnSync("bash", [path.join(tmp, "sign.sh")], {
        encoding: "utf8",
        env: {
          PATH: `${flaky}:${process.env.PATH}`,
          DIGEST: digest,
          TAGS: tags,
          FAKE_COSIGN_FAIL_REF: flakyRef,
          FAKE_COSIGN_FAIL_SIGNS: String(fails),
        },
      });
      assert.equal(result.status, wantStatus, result.stderr);
      assert.deepEqual(fs.readFileSync(record, "utf8").trim().split("\n"), wantRefs);
      assert.deepEqual(fs.readFileSync(delays, "utf8").trim().split("\n"), wantDelays);
      if (wantStatus !== 0) {
        assert.ok(result.stdout.includes(`cosign sign failed after 3 attempts for ${flakyRef}`));
      }
    }
    const empty = spawnSync("bash", [path.join(tmp, "sign.sh")], {
      encoding: "utf8",
      env: { PATH: `${bin}:${process.env.PATH}`, DIGEST: digest, TAGS: "" },
    });
    assert.notEqual(empty.status, 0, "empty tag set must fail");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("release publisher bounds Docker Hub signature visibility retries", () => {
  const raw = fs.readFileSync(
    path.join(ROOT, ".github", "workflows", "release-from-tag.yml"),
    "utf8",
  );
  const digest = `sha256:${"a".repeat(64)}`;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "release-signature-lag-"));
  try {
    const bin = path.join(tmp, "bin");
    const script = path.join(tmp, "verify.sh");
    fs.mkdirSync(bin);
    fs.writeFileSync(script, stepRunScript(raw, "Verify container image signatures"));
    for (const [name, lines] of [
      [
        "cosign",
        [
          'printf \'%s\\n\' "$*" >> "$FAKE_CALLS"',
          'elapsed=$(cat "$FAKE_CLOCK")',
          "if (( elapsed >= AVAILABLE_AT )); then exit 0; fi",
          'printf \'%s\\n\' "$((elapsed + VERIFY_DURATION))" > "$FAKE_CLOCK"',
          "printf '%s\\n' \"$VERIFY_ERROR\" >&2",
          "exit 1",
        ],
      ],
      [
        "sleep",
        [
          'printf \'%s\\n\' "$1" >> "$FAKE_SLEEPS"',
          'elapsed=$(cat "$FAKE_CLOCK")',
          'printf \'%s\\n\' "$((elapsed + $1))" > "$FAKE_CLOCK"',
        ],
      ],
      ["date", ['cat "$FAKE_CLOCK"']],
    ]) {
      fs.writeFileSync(path.join(bin, name), `#!/usr/bin/env bash\n${lines.join("\n")}\n`, {
        mode: 0o755,
      });
    }

    const callsPath = path.join(tmp, "calls.txt");
    const sleepsPath = path.join(tmp, "sleeps.txt");
    const clockPath = path.join(tmp, "clock.txt");
    const missing = "Error: no signatures found";
    const invalid = "Error: certificate identity did not match";
    for (const [registry, error, availableAt, duration, wantStatus, wantWait] of [
      ["docker.io", missing, 420, 0, 0, 470],
      ["docker.io", missing, 999, 0, 1, 600],
      ["docker.io", missing, 999, 25, 1, 400],
      ["docker.io", invalid, 999, 0, 1, 20],
      ["quay.io", missing, 999, 0, 1, 20],
    ]) {
      fs.writeFileSync(callsPath, "");
      fs.writeFileSync(sleepsPath, "");
      fs.writeFileSync(clockPath, "0\n");
      const repo = `${registry}/codeswhat/sockguard`;
      const result = spawnSync("bash", [script], {
        encoding: "utf8",
        timeout: 5000,
        env: {
          PATH: `${bin}:${process.env.PATH}`,
          DIGEST: digest,
          TAGS: `${repo}:3.5.12`,
          GITHUB_REPOSITORY: "CodesWhat/sockguard",
          FAKE_CALLS: callsPath,
          FAKE_SLEEPS: sleepsPath,
          FAKE_CLOCK: clockPath,
          AVAILABLE_AT: String(availableAt),
          VERIFY_ERROR: error,
          VERIFY_DURATION: String(duration),
        },
      });
      const context = `${registry}, ${error}, available at ${availableAt}s, ${duration}s per check`;
      assert.equal(result.status, wantStatus, `${context}: ${result.stderr}`);
      const calls = fs.readFileSync(callsPath, "utf8").trim().split("\n");
      const sleeps = fs.readFileSync(sleepsPath, "utf8").trim().split("\n").map(Number);
      assert.equal(
        sleeps.reduce((sum, delay) => sum + delay, 0),
        wantWait,
        context,
      );
      assert.equal(calls.length, sleeps.length + 1, context);
      const args = [
        "verify",
        "--certificate-identity-regexp",
        "^https://github.com/CodesWhat/sockguard/.github/workflows/release-from-tag.yml@refs/tags/.+$",
        "--certificate-oidc-issuer",
        "https://token.actions.githubusercontent.com",
        `${repo}@${digest}`,
      ].join(" ");
      assert.ok(
        calls.every((call) => call === args),
        context,
      );
      if (wantStatus !== 0)
        assert.ok(
          result.stdout.includes(`Cosign verification failed for ${repo}@${digest}`),
          context,
        );
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("release publisher retries Set up QEMU like Set up Docker Buildx", () => {
  const raw = fs.readFileSync(
    path.join(ROOT, ".github", "workflows", "release-from-tag.yml"),
    "utf8",
  );
  for (const name of [
    "Set up QEMU",
    "Wait before Set up QEMU retry",
    "Set up QEMU (retry)",
    "Wait before Set up QEMU final retry",
    "Set up QEMU (final retry)",
  ]) {
    assert.ok(raw.includes(`- name: ${name}\n`), `${name} missing`);
  }
});

// REL-21: the published-image Grype job only needs `imagetools inspect`, so it
// must not set up a builder under the release egress block.
test("published-image Grype scan has no Buildx setup and a bounded retrying digest step", () => {
  const raw = fs.readFileSync(
    path.join(ROOT, ".github", "workflows", "release-from-tag.yml"),
    "utf8",
  );
  const lines = raw.split("\n");
  const start = lines.findIndex((l) => l.includes('name: "Release: Grype Scan (Published Image'));
  assert.notEqual(start, -1, "published-image Grype job not found");
  const next = lines.findIndex((l, i) => i > start && /^ {2}[A-Za-z0-9_-]+:\s*$/u.test(l));
  const job = lines.slice(start, next === -1 ? lines.length : next);
  const jobText = job.join("\n");
  assert.doesNotMatch(jobText, /docker\/setup-buildx-action/u);
  assert.match(jobText, /^ {4}timeout-minutes: \d+$/mu, "job keeps its own timeout");

  const at = job.findIndex((l) => l.trim() === "- name: Resolve platform-specific digest");
  assert.notEqual(at, -1, "digest step not found");
  const end = job.findIndex((l, i) => i > at && /^ {6}- name:/u.test(l));
  const stepText = job.slice(at, end === -1 ? job.length : end).join("\n");
  const limit = /^ {8}timeout-minutes: (\d+)$/mu.exec(stepText);
  assert.ok(limit && Number(limit[1]) <= 5, "digest step has timeout-minutes <= 5");
  assert.match(stepText, /for attempt in 1 2 3/u);
  assert.match(stepText, /docker buildx version/u);

  const digest = `sha256:${"b".repeat(64)}`;
  const other = `sha256:${"c".repeat(64)}`;
  const manifest = JSON.stringify({
    manifests: [
      { digest: other, platform: { os: "linux", architecture: "amd64" } },
      { digest, platform: { os: "linux", architecture: "arm64" } },
    ],
  });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rel21-"));
  try {
    const bin = path.join(tmp, "bin");
    fs.mkdirSync(bin);
    const counter = path.join(tmp, "count.txt");
    fs.writeFileSync(path.join(bin, "sleep"), "#!/usr/bin/env bash\nexit 0\n", { mode: 0o755 });
    fs.writeFileSync(
      path.join(bin, "docker"),
      [
        "#!/usr/bin/env bash",
        'if [ "$2" = "version" ]; then exit 0; fi',
        `echo x >> "${counter}"`,
        `n=$(wc -l < "${counter}")`,
        'if [ "$n" -le "$FAKE_DOCKER_FAILS" ]; then exit 1; fi',
        `printf '%s' '${manifest}'`,
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    const script = path.join(tmp, "digest.sh");
    fs.writeFileSync(script, stepRunScript(job.join("\n"), "Resolve platform-specific digest"));
    for (const [fails, wantStatus] of [
      [0, 0],
      [2, 0],
      [3, 1],
    ]) {
      fs.rmSync(counter, { force: true });
      const out = path.join(tmp, "out.txt");
      fs.rmSync(out, { force: true });
      fs.writeFileSync(out, "");
      const r = spawnSync("bash", [script], {
        encoding: "utf8",
        env: {
          PATH: `${bin}:${process.env.PATH}`,
          IMAGE_REF: "ghcr.io/codeswhat/sockguard:2.4.0",
          PLATFORM: "linux/arm64",
          GITHUB_OUTPUT: out,
          FAKE_DOCKER_FAILS: String(fails),
        },
      });
      assert.equal(r.status === 0 ? 0 : 1, wantStatus, `fails=${fails}: ${r.stdout}${r.stderr}`);
      if (wantStatus === 0) {
        assert.equal(
          fs.readFileSync(out, "utf8").trim(),
          `ref=ghcr.io/codeswhat/sockguard@${digest}`,
        );
      } else {
        assert.match(r.stdout, /failed 3 times/u);
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

const IMAGE_PLATFORMS = ["linux/amd64", "linux/arm64", "linux/arm/v7"];
const PLATFORM_SCANS = [
  ["release-from-tag.yml", "Release: Grype Scan (Published Image"],
  ["security-grype.yml", "Security: Grype Scan (Published Release Image"],
];

function publishedScanJob(file, jobName) {
  const lines = fs.readFileSync(path.join(ROOT, ".github", "workflows", file), "utf8").split("\n");
  const start = lines.findIndex((l) => l.includes(`name: "${jobName}`));
  assert.notEqual(start, -1, `${file}: published-image Grype job not found`);
  const next = lines.findIndex((l, i) => i > start && /^ {2}[A-Za-z0-9_-]+:\s*$/u.test(l));
  return lines.slice(start, next === -1 ? lines.length : next).join("\n");
}

// Runs a job's digest step against a fake `docker` that prints this index.
function resolveDigest(job, platform, manifests) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "platform-digest-"));
  try {
    fs.writeFileSync(path.join(tmp, "index.json"), JSON.stringify({ manifests }));
    fs.writeFileSync(
      path.join(tmp, "docker"),
      `#!/usr/bin/env bash\nif [ "$2" = "version" ]; then exit 0; fi\ncat "${tmp}/index.json"\n`,
      { mode: 0o755 },
    );
    const script = path.join(tmp, "digest.sh");
    fs.writeFileSync(script, stepRunScript(job, "Resolve platform-specific digest"));
    const out = path.join(tmp, "out.txt");
    fs.writeFileSync(out, "");
    const r = spawnSync("bash", [script], {
      encoding: "utf8",
      env: {
        PATH: `${tmp}:${process.env.PATH}`,
        IMAGE_REF: "ghcr.io/codeswhat/sockguard:9.9.9",
        IMAGE_TAG: "9.9.9",
        GITHUB_REPOSITORY: "CodesWhat/sockguard",
        PLATFORM: platform,
        GITHUB_OUTPUT: out,
      },
    });
    return { status: r.status, stdout: r.stdout, output: fs.readFileSync(out, "utf8").trim() };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const entry = (letter, architecture, variant) => ({
  digest: `sha256:${letter.repeat(64)}`,
  platform: { os: "linux", architecture, ...(variant ? { variant } : {}) },
});
// arm64 carries v8 here, and an arm/v6 entry sits ahead of v7, so matching on
// architecture or variant alone picks the wrong manifest.
const INDEX = [
  entry("a", "amd64"),
  entry("b", "arm64", "v8"),
  entry("c", "arm", "v6"),
  entry("d", "arm", "v7"),
  { digest: `sha256:${"e".repeat(64)}`, platform: { os: "unknown", architecture: "unknown" } },
];

test("the release publishes and scans the same image platforms", () => {
  const release = fs.readFileSync(
    path.join(ROOT, ".github", "workflows", "release-from-tag.yml"),
    "utf8",
  );
  assert.equal(/^ {2}DOCKER_PLATFORMS: (.+)$/mu.exec(release)?.[1], IMAGE_PLATFORMS.join(","));
  for (const [file, jobName] of PLATFORM_SCANS) {
    const matrix = [...publishedScanJob(file, jobName).matchAll(/^ {10}- platform: (\S+)$/gmu)];
    assert.deepEqual(
      matrix.map((m) => m[1]),
      IMAGE_PLATFORMS,
      file,
    );
  }
});

test("published-image scans resolve each platform to its own manifest", () => {
  for (const [file, jobName] of PLATFORM_SCANS) {
    const job = publishedScanJob(file, jobName);
    for (const [platform, letter] of [
      ["linux/amd64", "a"],
      ["linux/arm64", "b"],
      ["linux/arm/v7", "d"],
    ]) {
      const r = resolveDigest(job, platform, INDEX);
      assert.equal(r.status, 0, `${file} ${platform}: ${r.stdout}`);
      assert.equal(
        r.output,
        `ref=ghcr.io/codeswhat/sockguard@sha256:${letter.repeat(64)}`,
        `${file} ${platform}`,
      );
    }
  }
});

test("a missing platform fails the scan, except arm/v7 on an already published release", () => {
  for (const [file, jobName] of PLATFORM_SCANS) {
    const job = publishedScanJob(file, jobName);
    for (const platform of IMAGE_PLATFORMS) {
      const without = INDEX.filter(
        (m) =>
          `${m.platform.os}/${m.platform.architecture}` !==
          platform.split("/").slice(0, 2).join("/"),
      );
      const r = resolveDigest(job, platform, without);
      const skips = file === "security-grype.yml" && platform === "linux/arm/v7";
      assert.equal(r.status === 0, skips, `${file} ${platform}: ${r.stdout}`);
      assert.equal(r.output, "", `${file} ${platform} must not emit a ref`);
      assert.match(
        r.stdout,
        skips ? /^::notice::.*skipping/mu : /^::error::No manifest found/mu,
        `${file} ${platform}`,
      );
    }
  }
  // With no ref there's nothing for the scanner or the SARIF upload to run on.
  const job = publishedScanJob(...PLATFORM_SCANS[1]);
  assert.match(job, /^ {8}if: steps\.platform_digest\.outputs\.ref != ''$/mu);
  assert.match(job, /^ {8}if: always\(\) && steps\.grype\.outcome != 'skipped' && /mu);
});
