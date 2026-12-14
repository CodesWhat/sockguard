import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkReleasedSections,
  firstDifference,
  parseSections,
} from "./verify-changelog-released-sections.mjs";

const scriptPath = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "verify-changelog-released-sections.mjs",
);

// A pre-push hook exports GIT_DIR; without scrubbing it these temp repos would
// operate on the real one.
function cleanEnv() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.startsWith("GIT_")) {
      delete env[key];
    }
  }
  return env;
}

function git(repo, ...args) {
  return execFileSync(
    "git",
    [
      "-C",
      repo,
      "-c",
      "user.name=t",
      "-c",
      "user.email=t@example.com",
      "-c",
      "commit.gpgsign=false",
      "-c",
      "tag.gpgsign=false",
      ...args,
    ],
    { encoding: "utf8", env: cleanEnv(), stdio: ["ignore", "pipe", "pipe"] },
  );
}

function changelog(sections) {
  return `# Changelog\n\n${sections.join("\n\n")}\n`;
}

const UNRELEASED = "## [Unreleased]\n\n### Added\n\n- next thing";
const V1 = "## [1.0.0] - 2026-01-01\n\n### Added\n\n- first";
const V2_RC = "## [1.1.0-rc.1] - 2026-02-01\n\n### Added\n\n- second\n- third";

function makeRepo(run) {
  const repo = mkdtempSync(join(tmpdir(), "sockguard-changelog-guard-"));
  try {
    git(repo, "init", "-q");
    writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, V1]));
    git(repo, "add", "CHANGELOG.md");
    git(repo, "commit", "-q", "-m", "release 1.0.0");
    git(repo, "tag", "v1.0.0");
    writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, V2_RC, V1]));
    git(repo, "commit", "-q", "-am", "rc 1.1.0");
    git(repo, "tag", "v1.1.0-rc.1");
    run(repo);
  } finally {
    rmSync(repo, { force: true, recursive: true });
  }
}

describe("verify-changelog-released-sections", () => {
  it("parses sections and strips the heading", () => {
    const sections = parseSections(changelog([UNRELEASED, V1]));
    assert.deepEqual(
      sections.map((s) => s.version),
      ["Unreleased", "1.0.0"],
    );
    assert.equal(sections[1].body, "### Added\n\n- first");
  });

  it("reports the first differing line", () => {
    assert.deepEqual(firstDifference("a\nb\nc", "a\nx\nc"), { line: 2, tagged: "b", current: "x" });
    assert.equal(firstDifference("a\nb", "a\nb"), null);
    assert.deepEqual(firstDifference("a", "a\nextra"), {
      line: 2,
      tagged: undefined,
      current: "extra",
    });
  });

  it("passes when tagged sections are untouched and Unreleased changes", () => {
    makeRepo((repo) => {
      writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED + "\n- more", V2_RC, V1]));
      const { problems, checked } = checkReleasedSections({ repo });
      assert.deepEqual(problems, []);
      assert.deepEqual(checked, ["1.1.0-rc.1", "1.0.0"]);
    });
  });

  it("fails when an entry lands under a tagged rc section", () => {
    makeRepo((repo) => {
      writeFileSync(
        join(repo, "CHANGELOG.md"),
        changelog([UNRELEASED, V2_RC + "\n- landed later", V1]),
      );
      const { problems } = checkReleasedSections({ repo });
      assert.equal(problems.length, 1);
      assert.match(problems[0], /\[1\.1\.0-rc\.1\] differs from v1\.1\.0-rc\.1/u);
      assert.match(problems[0], /line is 5 of the section body/u);
      assert.match(problems[0], /landed later/u);
    });
  });

  it("ignores sections whose tag does not exist", () => {
    makeRepo((repo) => {
      const v3 = "## [1.2.0] - 2026-03-01\n\n- not tagged yet";
      writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, v3, V2_RC, V1]));
      const { problems, checked } = checkReleasedSections({ repo });
      assert.deepEqual(problems, []);
      assert.deepEqual(checked, ["1.1.0-rc.1", "1.0.0"]);
    });
  });

  it("only checks the newest sections up to the limit", () => {
    makeRepo((repo) => {
      writeFileSync(
        join(repo, "CHANGELOG.md"),
        changelog([UNRELEASED, V2_RC, V1 + "\n- link fix"]),
      );
      assert.deepEqual(checkReleasedSections({ repo, limit: 1 }).problems, []);
      assert.equal(checkReleasedSections({ repo, limit: 2 }).problems.length, 1);
      assert.equal(checkReleasedSections({ repo, limit: 0 }).problems.length, 1);
    });
  });

  it("exits non-zero with the Unreleased hint from the CLI", () => {
    makeRepo((repo) => {
      writeFileSync(
        join(repo, "CHANGELOG.md"),
        changelog([UNRELEASED, V2_RC + "\n- landed later", V1]),
      );
      const result = spawnSync("node", [scriptPath, "--repo", repo], {
        encoding: "utf8",
        env: cleanEnv(),
      });
      assert.equal(result.status, 1);
      assert.match(result.stderr, /Unreleased/u);
    });
  });

  it("fetches missing tags from origin when asked", () => {
    makeRepo((origin) => {
      const clone = mkdtempSync(join(tmpdir(), "sockguard-changelog-guard-clone-"));
      try {
        execFileSync("git", ["clone", "-q", "--no-tags", `file://${origin}`, clone], {
          env: cleanEnv(),
          stdio: "ignore",
        });
        assert.deepEqual(checkReleasedSections({ repo: clone }).checked, []);
        const { problems, checked } = checkReleasedSections({ repo: clone, fetch: true });
        assert.deepEqual(problems, []);
        assert.deepEqual(checked, ["1.1.0-rc.1", "1.0.0"]);
      } finally {
        rmSync(clone, { force: true, recursive: true });
      }
    });
  });

  it("fails when a tag's CHANGELOG lacks the section", () => {
    makeRepo((repo) => {
      writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, V1]));
      git(repo, "commit", "-q", "-am", "drop rc section");
      git(repo, "tag", "v1.2.0");
      writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, "## [1.2.0]\n\n- x", V1]));
      const { problems } = checkReleasedSections({ repo, limit: 1 });
      assert.equal(problems.length, 1);
      assert.match(problems[0], /v1\.2\.0:CHANGELOG\.md has no \[1\.2\.0\] section/u);
    });
  });

  it("fails when a tag has no CHANGELOG at all", () => {
    makeRepo((repo) => {
      writeFileSync(join(repo, "README.md"), "x\n");
      git(repo, "add", "README.md");
      git(repo, "rm", "-q", "CHANGELOG.md");
      git(repo, "commit", "-q", "-m", "remove changelog");
      git(repo, "tag", "v1.2.0");
      writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, "## [1.2.0]\n\n- x", V1]));
      const { problems } = checkReleasedSections({ repo, limit: 1 });
      assert.equal(problems.length, 1);
      assert.match(problems[0], /CHANGELOG\.md does not exist at v1\.2\.0/u);
    });
  });

  it("exits 1 when ls-remote or fetch fails", () => {
    makeRepo((repo) => {
      // No origin remote, so ls-remote fails.
      const result = spawnSync("node", [scriptPath, "--repo", repo, "--fetch"], {
        encoding: "utf8",
        env: cleanEnv(),
      });
      assert.equal(result.status, 1);
      assert.notEqual(result.stderr, "");
    });
  });

  it("fails with --fetch when versioned sections exist but none could be checked", () => {
    makeRepo((origin) => {
      const clone = mkdtempSync(join(tmpdir(), "sockguard-changelog-guard-empty-"));
      try {
        execFileSync("git", ["clone", "-q", "--no-tags", `file://${origin}`, clone], {
          env: cleanEnv(),
          stdio: "ignore",
        });
        // Origin loses its tags, so nothing is fetchable.
        git(origin, "tag", "-d", "v1.0.0");
        git(origin, "tag", "-d", "v1.1.0-rc.1");
        const { problems, checked } = checkReleasedSections({ repo: clone, fetch: true });
        assert.deepEqual(checked, []);
        assert.equal(problems.length, 1);
        assert.match(problems[0], /none has a tag to check/u);
        const result = spawnSync("node", [scriptPath, "--repo", clone, "--fetch"], {
          encoding: "utf8",
          env: cleanEnv(),
        });
        assert.equal(result.status, 1);
        assert.match(result.stderr, /none has a tag to check/u);
      } finally {
        rmSync(clone, { force: true, recursive: true });
      }
    });
  });

  it("runs the CLI main guard from a path containing a space", () => {
    makeRepo((repo) => {
      const spaced = realpathSync(mkdtempSync(join(tmpdir(), "sockguard changelog spaced-")));
      try {
        const copy = join(spaced, "verify-changelog-released-sections.mjs");
        writeFileSync(copy, readFileSync(scriptPath, "utf8"));
        writeFileSync(join(repo, "CHANGELOG.md"), changelog([UNRELEASED, V2_RC + "\n- late", V1]));
        const result = spawnSync("node", [copy, "--repo", repo], {
          encoding: "utf8",
          env: cleanEnv(),
        });
        assert.equal(result.status, 1);
      } finally {
        rmSync(spaced, { force: true, recursive: true });
      }
    });
  });
});
