import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const repoRoot = resolve(import.meta.dirname, "..");
const workflowPath = ".github/workflows/quality-mutation-monthly.yml";

describe("quality mutation workflow", () => {
  it("derives the matrix and the expected report count from one discover step", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");

    // The matrix and the badge's expected-report count both come from the
    // discover job. If either side is hardcoded again they can drift, and
    // the badge either never publishes or publishes a partial score.
    assert.match(
      source,
      /^\s+matrix: \$\{\{ fromJSON\(needs\.discover\.outputs\.matrix\) \}\}$/mu,
      "gremlins matrix is not read from the discover job",
    );
    assert.match(
      source,
      /^\s+EXPECTED_REPORTS: \$\{\{ needs\.discover\.outputs\.count \}\}$/mu,
      "expected report count is not read from the discover job",
    );
    assert.match(
      source,
      /^\s+expected_reports=\$\{EXPECTED_REPORTS\}$/mu,
      "expected_reports is not assigned from EXPECTED_REPORTS",
    );
    assert.match(
      source,
      /bash scripts\/ci\/mutation-matrix\.sh/u,
      "discover job does not run scripts/ci/mutation-matrix.sh",
    );
  });

  it("lists every tested app/internal package and shards large packages without overlap", () => {
    const out = execFileSync("bash", [resolve(repoRoot, "scripts/ci/mutation-matrix.sh")], {
      encoding: "utf8",
    });
    const parsed = JSON.parse(out);

    // fromJSON() feeds this straight into strategy.matrix, where any key
    // other than include/exclude is read as a matrix dimension. A stray
    // scalar key made the whole gremlins job fail to expand once already.
    assert.deepEqual(
      Object.keys(parsed),
      ["include"],
      "matrix JSON must carry only an include key",
    );
    const { include } = parsed;
    assert.ok(include.length > 0, "matrix is empty");
    const names = include.map((entry) => entry.name);
    assert.equal(new Set(names).size, names.length, "a matrix job is listed twice");

    assert.ok(include.length <= 256, "the matrix exceeds GitHub's job limit");

    // Independent derivation of the eligible set: every directory under
    // app/internal, at any depth, with a source file and a test file,
    // skipping testdata trees and the two test-fixture packages.
    const fixtures = new Set(["contract", "testcert", "testhelp"]);
    const eligible = [];
    const walk = (rel) => {
      const dir = resolve(repoRoot, "app", "internal", rel);
      const entries = readdirSync(dir, { withFileTypes: true });
      const files = entries.filter((e) => e.isFile() && e.name.endsWith(".go")).map((e) => e.name);
      if (
        rel !== "" &&
        !fixtures.has(rel) &&
        files.some((f) => f.endsWith("_test.go")) &&
        files.some((f) => !f.endsWith("_test.go"))
      ) {
        eligible.push(rel);
      }
      for (const e of entries) {
        if (!e.isDirectory() || e.name === "testdata") continue;
        walk(rel === "" ? e.name : `${rel}/${e.name}`);
      }
    };
    walk("");

    const byPackage = Map.groupBy(include, (entry) => entry.package);
    assert.deepEqual(
      [...byPackage.keys()].sort(),
      eligible.map((rel) => `./app/internal/${rel}`).sort(),
      "matrix packages differ from the recursively derived eligible set",
    );

    for (const rel of ["cmd", "config", "filter", "httpjson", "logging", "proxy"]) {
      assert.ok(byPackage.has(`./app/internal/${rel}`), `${rel} missing from the matrix`);
    }
    const shardCounts = new Map([
      ["cmd", 6],
      ["config", 6],
      ["filter", 12],
    ]);
    for (const rel of eligible) {
      const packagePath = `./app/internal/${rel}`;
      const packageName = rel.replaceAll("/", "-");
      const jobs = byPackage.get(packagePath);
      const count = shardCounts.get(rel);
      if (!count) {
        assert.deepEqual(jobs, [{ name: packageName, package: packagePath }]);
        continue;
      }

      assert.deepEqual(
        jobs.map((entry) => entry.name),
        Array.from({ length: count }, (_, i) => `${packageName}-${i + 1}`),
      );
      const patterns = jobs.map((entry) => {
        assert.ok(entry.exclude_files, `${entry.name} must exclude the other shards' files`);
        return new RegExp(entry.exclude_files, "u");
      });
      const sourceFiles = readdirSync(resolve(repoRoot, packagePath)).filter(
        (name) => name.endsWith(".go") && !name.endsWith("_test.go"),
      );
      const assignedCounts = jobs.map(() => 0);
      for (const name of sourceFiles) {
        const matching = patterns.flatMap((pattern, i) =>
          pattern.test(`/checkout/${packagePath}/${name}`) ? [] : [i],
        );
        assert.equal(matching.length, 1, `${rel}/${name} must belong to exactly one shard`);
        assignedCounts[matching[0]]++;
      }
      assert.ok(
        assignedCounts.every((count) => count > 0),
        `${rel} has an empty shard`,
      );
    }
  });

  it("passes each shard job's exclusion to Gremlins", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    assert.match(source, /EXCLUDE_FILES: \$\{\{ matrix\.exclude_files \}\}/u);
    assert.match(source, /args\+=\(--exclude-files "\$EXCLUDE_FILES"\)/u);
    assert.match(source, /gremlins "\$\{args\[@\]\}" "\$\{PACKAGE\}"/u);
  });

  it("caps memory per mutant test process group", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    assert.match(source, /args=\(unleash --tags="" --test-memory-limit=1G\)/u);
  });

  it("stores the live mutation report outside the module and uploads it from there", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    assert.match(source, /\| tee "\$\{RUNNER_TEMP\}\/mutation-report\.txt"/u);
    assert.match(source, /tail -20 "\$\{RUNNER_TEMP\}\/mutation-report\.txt"/u);
    assert.match(source, /path: \$\{\{ runner\.temp \}\}\/mutation-report\.txt/u);
    assert.match(source, /reports\/\*\/mutation-report\.txt/u);
  });

  it("keeps the write credential out of every job a branch run can reach", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    const jobsStart = source.indexOf("\njobs:\n");
    assert.notEqual(jobsStart, -1, "jobs: block not found");
    const jobsSource = source.slice(jobsStart);

    // A job header is a two-space-indented key under `jobs:` (`  discover:`,
    // `  update-badge:`, ...). Slicing the file into job bodies this way,
    // rather than searching the whole file, means a marker string anywhere
    // outside `update-badge` -- including in a comment or in another job's
    // `on:`-block lookalike -- is caught instead of only checked by position.
    const headerRe = /^ {2}([a-z-]+):$/gmu;
    const headers = [...jobsSource.matchAll(headerRe)];
    assert.ok(headers.length > 0, "no job headers found under jobs:");
    assert.ok(
      headers.some((m) => m[1] === "update-badge"),
      "update-badge job not found",
    );

    const sections = headers.map((m, i) => {
      const end = i + 1 < headers.length ? headers[i + 1].index : jobsSource.length;
      return { name: m[1], body: jobsSource.slice(m.index, end) };
    });

    // `mutation/*` branch pushes run this file as authored on the branch.
    // Only the badge job may hold contents: write or a persisted
    // credential, and it must be gated off non-default branches at job
    // level so it is never scheduled for such a run.
    for (const { name, body } of sections) {
      for (const marker of ["contents: write", "persist-credentials: true"]) {
        const present = body.includes(marker);
        if (name === "update-badge") {
          assert.ok(present, `update-badge section is missing ${marker}`);
        } else {
          assert.ok(!present, `${marker} found in the ${name} job, not just update-badge`);
        }
      }
    }

    const badgeSection = sections.find((s) => s.name === "update-badge").body;
    const jobIf = badgeSection.match(/^\s{4}if: (.+)$/mu);
    assert.ok(jobIf, "update-badge has no job-level if");
    assert.match(
      jobIf[1],
      /github\.event\.repository\.default_branch/u,
      "update-badge is not gated to the default branch",
    );
    assert.match(
      jobIf[1],
      /github\.ref\s*==\s*format\('refs\/heads\/\{0\}',\s*github\.event\.repository\.default_branch\)/u,
      "update-badge if does not compare github.ref against the default branch",
    );
  });

  it("publishes the badge to a dedicated badges branch, never to main or a dev branch", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    const badgeStart = source.indexOf("  update-badge:\n");
    assert.notEqual(badgeStart, -1, "update-badge job not found");
    const badge = source.slice(badgeStart);

    // The default branch is where this job *runs* (the gate above). Pushing
    // to main failed outright -- the ruleset answers "Changes must be made
    // through a pull request" (run 34041041301) -- and a direct push to the
    // development branch would land a commit no required status check ever
    // ran on, which the dev/* ruleset can't allow once it requires them.
    assert.match(
      badge,
      /git push origin "HEAD:refs\/heads\/badges"/u,
      "the badge commit does not push the fully qualified badges ref",
    );
    assert.doesNotMatch(
      badge,
      /git push origin "HEAD:refs\/heads\/\$\{/u,
      "the badge job pushes to a computed branch",
    );
    assert.doesNotMatch(
      badge,
      /active-dev-branch\.sh/u,
      "the badge job still resolves the development branch",
    );
    assert.match(
      badge,
      /git ls-remote --heads origin refs\/heads\/badges/u,
      "the badges branch is not looked up with a fully qualified ls-remote",
    );
    assert.match(
      badge,
      /git fetch --depth=1 origin "\+refs\/heads\/badges:refs\/remotes\/origin\/badges"/u,
    );
    assert.match(
      badge,
      /git checkout --orphan badges\n\s+git rm -rf --quiet \./u,
      "a missing badges branch is not created as an empty orphan",
    );
    assert.match(
      badge,
      /git status --porcelain -- mutation-score\.json/u,
      "the badge commit is not skipped when the content is unchanged",
    );
    assert.doesNotMatch(badge, /\.github\/badges\//u, "the badge job still touches .github/badges");

    // The JSON is written outside the work tree, before the checkout swaps
    // the tree for the badges branch, then copied in and committed.
    const writeIndex = badge.indexOf("      - name: Write badge JSON\n");
    const checkoutIndex = badge.indexOf("      - name: Check out the badges branch\n");
    const commitIndex = badge.indexOf("      - name: Commit badge JSON\n");
    assert.ok(writeIndex !== -1, "write step not found");
    assert.ok(
      writeIndex < checkoutIndex && checkoutIndex < commitIndex,
      "the badge steps are out of order",
    );
  });

  it("reports the parsed count when the report set is incomplete", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    const incompleteStart = source.indexOf(
      '          if [ "$reports_found" -ne "$expected_reports" ]; then',
    );
    assert.notEqual(incompleteStart, -1, "incomplete-report branch not found");
    const incompleteEnd = source.indexOf("          fi", incompleteStart);
    assert.notEqual(incompleteEnd, -1, "end of incomplete-report branch not found");
    const incompleteBranch = source.slice(incompleteStart, incompleteEnd);
    const exitIndex = incompleteBranch.indexOf("            exit 0");
    assert.notEqual(exitIndex, -1, "incomplete-report exit not found");

    for (const output of ["reports_found", "expected_reports"]) {
      const exportIndex = incompleteBranch.indexOf(
        `            echo "${output}=\${${output}}" >> "$GITHUB_OUTPUT"`,
      );
      assert.ok(
        exportIndex !== -1 && exportIndex < exitIndex,
        `${output} is not exported before the incomplete-report exit`,
      );
    }

    const summaryStart = source.indexOf("      - name: Summary\n");
    assert.notEqual(summaryStart, -1, "mutation summary step not found");
    const summary = source.slice(summaryStart);
    assert.match(
      summary,
      /EXPECTED_REPORTS: \$\{\{ steps\.score\.outputs\.expected_reports \}\}/u,
      "summary does not consume expected_reports",
    );
    assert.match(
      summary,
      /Incomplete report set: \$\{REPORTS_FOUND\} of \$\{EXPECTED_REPORTS\}; badge left unchanged\./u,
      "summary does not distinguish an incomplete report set from an empty one",
    );
  });

  it("names the discovery failure in the summary instead of formatting blank counts", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    const discoveryStart = source.indexOf(
      '          if ! [[ "${expected_reports}" =~ ^[1-9][0-9]*$ ]]; then',
    );
    assert.notEqual(discoveryStart, -1, "discovery-failure branch not found");
    const discoveryEnd = source.indexOf("          fi", discoveryStart);
    const discoveryBranch = source.slice(discoveryStart, discoveryEnd);
    const exitIndex = discoveryBranch.indexOf("            exit 0");
    assert.notEqual(exitIndex, -1, "discovery-failure exit not found");
    const reasonIndex = discoveryBranch.indexOf(
      '            echo "skip_reason=${skip_reason}" >> "$GITHUB_OUTPUT"',
    );
    assert.ok(
      reasonIndex !== -1 && reasonIndex < exitIndex,
      "skip_reason is not exported before the discovery-failure exit",
    );

    const summary = source.slice(source.indexOf("      - name: Summary\n"));
    assert.match(
      summary,
      /SKIP_REASON: \$\{\{ steps\.score\.outputs\.skip_reason \}\}/u,
      "summary does not consume skip_reason",
    );
    assert.match(
      summary,
      /if \[ "\$SKIP" = "true" \] && \[ -n "\$SKIP_REASON" \]; then\n\s+(#.*\n\s+)*echo "- \$\{SKIP_REASON\}; badge left unchanged\."/u,
      "summary does not print the discovery failure reason on the reason-bearing skip path",
    );
  });

  it("filters the matrix to the named legs and rejects unknown names", () => {
    const script = resolve(repoRoot, "scripts/ci/mutation-matrix.sh");
    const run = (only) =>
      execFileSync("bash", [script], {
        encoding: "utf8",
        env: { ...process.env, MUTATION_ONLY: only },
      });

    const all = JSON.parse(run("")).include.map((entry) => entry.name);
    assert.ok(all.includes("route") && all.includes("metrics"));

    const picked = JSON.parse(run("route, metrics"));
    assert.deepEqual(Object.keys(picked), ["include"]);
    assert.deepEqual(picked.include.map((entry) => entry.name).sort(), ["metrics", "route"]);

    const allShards = JSON.parse(run("")).include;
    const cmdShards = allShards.filter((entry) => entry.package === "./app/internal/cmd");
    assert.deepEqual(JSON.parse(run("cmd")).include, cmdShards);
    const filterShard = allShards.find((entry) => entry.name === "filter-1");
    assert.ok(filterShard.exclude_files);
    assert.deepEqual(JSON.parse(run("filter-1")).include, [filterShard]);
    assert.deepEqual(JSON.parse(run("cmd,cmd-1")).include, cmdShards);

    assert.throws(
      () =>
        execFileSync("bash", [script], {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, MUTATION_ONLY: "route,nope" },
        }),
      /unknown mutation leg\(s\): nope/u,
    );
  });

  it("takes the leg filter through env and never publishes a filtered badge", () => {
    const source = readFileSync(resolve(repoRoot, workflowPath), "utf8");
    assert.match(source, /^\s+packages:$/mu, "workflow_dispatch has no packages input");
    assert.match(
      source,
      /^\s+MUTATION_ONLY: \$\{\{ inputs\.packages \}\}$/mu,
      "discover step does not pass the filter through env",
    );
    const discover = source.slice(source.indexOf("  discover:\n"), source.indexOf("  gremlins:\n"));
    const run = discover.slice(discover.indexOf("        run: |"));
    assert.doesNotMatch(run, /\$\{\{/u, "discover script interpolates an expression");

    const badge = source.slice(source.indexOf("  update-badge:\n"));
    const jobIf = badge.match(/^\s{4}if: (.+)$/mu);
    assert.ok(jobIf, "update-badge has no job-level if");
    assert.match(
      jobIf[1],
      /inputs\.packages == ''/u,
      "update-badge is not gated on an empty filter",
    );
  });
});
