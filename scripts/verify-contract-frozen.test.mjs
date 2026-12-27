import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  checkContract,
  contractLines,
  droppedLines,
  moduleMajor,
  releasedTags,
  removedLine,
} from "./verify-contract-frozen.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const scriptPath = resolve(here, "verify-contract-frozen.mjs");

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

function write(repo, file, text) {
  mkdirSync(dirname(join(repo, file)), { recursive: true });
  writeFileSync(join(repo, file), text);
}

function contract(repo, lines, major = 3) {
  write(repo, `app/contract/v${major}.txt`, `# header\n${lines.join("\n")}\n`);
}

// changelog lists the released versions, newest first.
function changelog(repo, ...versions) {
  const sections = ["Unreleased", ...versions].map((v) => `## [${v}]\n\n- entry\n`);
  write(repo, "CHANGELOG.md", `# Changelog\n\n${sections.join("\n")}`);
}

function commit(repo, message, tag) {
  git(repo, "add", ".");
  git(repo, "commit", "-q", "--allow-empty", "-m", message);
  if (tag) {
    git(repo, "tag", tag);
  }
}

function withRepo(run) {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), "sockguard-contract-guard-")));
  try {
    git(repo, "init", "-q");
    write(repo, "go.mod", "module example.com/proxy/v3\n");
    run(repo);
  } finally {
    rmSync(repo, { force: true, recursive: true });
  }
}

const LINES = ["command serve", "reason_code a", "reason_code b"];

describe("verify-contract-frozen", () => {
  it("reads facts, the module major and the released sections", () => {
    assert.deepEqual(contractLines("# c\n\ncommand serve\r\nreason_code a\n"), [
      "command serve",
      "reason_code a",
    ]);
    assert.equal(moduleMajor("module example.com/proxy/v12\n\ngo 1.27\n"), 12);
    assert.throws(() => moduleMajor("module example.com/proxy\n"), /major version/);
    assert.deepEqual(
      releasedTags("## [Unreleased]\n## [3.11.0-rc.1]\n## [3.10.0] - x\n## [2.99.0]\n", 3),
      ["v3.10.0"],
    );
    assert.deepEqual(releasedTags("## [3.5.17]\n## [3.10.0]\n## [3.6.0]\n## [3.5.9]\n", 3), [
      "v3.10.0",
      "v3.6.0",
      "v3.5.17",
      "v3.5.9",
    ]);
  });

  it("reads a removal entry only with a reason", () => {
    assert.equal(
      removedLine("removed flag (root) --config string -c -- CVE-1"),
      "flag (root) --config string -c",
    );
    assert.equal(removedLine("removed reason_code a --"), null);
    assert.equal(removedLine("removed reason_code a --   "), null);
    assert.equal(removedLine("removed reason_code a"), null);
    assert.equal(removedLine("removed removed reason_code a -- x -- y"), null);
  });

  it("accepts a missing line only with its removal entry", () => {
    const released = ["reason_code a", "reason_code b"];
    const recorded = "removed reason_code a -- leaked a secret";
    assert.deepEqual(droppedLines(released, ["reason_code b", recorded]), []);
    assert.deepEqual(droppedLines(released, ["reason_code b", "removed reason_code a --"]), [
      "reason_code a",
    ]);
    assert.deepEqual(droppedLines(released, ["removed reason_code b -- x"]), ["reason_code a"]);
  });

  it("keeps a released removal entry", () => {
    const released = ["removed reason_code a -- leaked a secret"];
    assert.deepEqual(droppedLines(released, []), released);
    assert.deepEqual(droppedLines(released, ["removed reason_code a -- reworded"]), []);
    assert.deepEqual(droppedLines(released, ["reason_code a"]), []);
  });

  it("fails on an output field that stops being required", () => {
    const required = "schema_field refusal.schema.json reason_code string required";
    const optional = "schema_field refusal.schema.json reason_code string optional";
    assert.deepEqual(droppedLines([required], [optional]), [required]);
    assert.deepEqual(droppedLines([optional], [required]), []);
    assert.deepEqual(droppedLines([optional], []), [optional]);
    const input = "schema_field sockguard.schema.json listen object optional";
    assert.deepEqual(droppedLines([input], [input.replace(/optional$/, "required")]), [input]);
  });

  it("passes before the major has a stable release", () => {
    withRepo((repo) => {
      changelog(repo, "3.0.0-rc.1", "2.9.0");
      contract(repo, LINES);
      commit(repo, "rc", "v3.0.0-rc.1");
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, []);
      assert.match(result.message, /no stable v3 release/);
    });
  });

  it("passes when the last release has no contract file", () => {
    withRepo((repo) => {
      changelog(repo, "3.0.0");
      commit(repo, "release", "v3.0.0");
      contract(repo, LINES);
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, []);
      assert.match(result.message, /v3\.0\.0 has no app\/contract\/v3\.txt/);
    });
  });

  it("allows added lines and comment changes", () => {
    withRepo((repo) => {
      changelog(repo, "3.0.0");
      contract(repo, LINES);
      commit(repo, "release", "v3.0.0");
      write(
        repo,
        "app/contract/v3.txt",
        `# new header\n${[...LINES, "reason_code c"].join("\n")}\n`,
      );
      assert.deepEqual(checkContract({ repo }).removed, []);
    });
  });

  it("fails on a removed line", () => {
    withRepo((repo) => {
      changelog(repo, "3.0.0");
      contract(repo, LINES);
      commit(repo, "release", "v3.0.0");
      contract(repo, ["command serve", "reason_code b2"]);
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, ["reason_code a", "reason_code b"]);
      assert.match(result.message, /v3\.0\.0/);

      const run = spawnSync(process.execPath, [scriptPath, "--repo", repo], {
        encoding: "utf8",
        env: cleanEnv(),
      });
      assert.equal(run.status, 1);
      assert.match(run.stderr, /::error::/);
      assert.match(run.stderr, /reason_code a/);
    });
  });

  it("compares a maintenance branch with its own last release", () => {
    withRepo((repo) => {
      contract(repo, ["reason_code kept"]);
      commit(repo, "3.5.1", "v3.5.1");
      contract(repo, ["reason_code kept", "reason_code newer_minor"]);
      commit(repo, "3.6.0", "v3.6.0");
      contract(repo, ["reason_code kept"]);
      changelog(repo, "3.5.1", "3.5.0");
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, []);
      assert.match(result.message, /v3\.5\.1/);
    });
  });

  it("uses the release below one that is being cut", () => {
    withRepo((repo) => {
      changelog(repo, "3.1.0");
      contract(repo, LINES);
      commit(repo, "release", "v3.1.0");
      changelog(repo, "3.2.0", "3.1.0");
      contract(repo, ["command serve", "reason_code a"]);
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, ["reason_code b"]);
      assert.match(result.message, /v3\.1\.0/);
    });
  });

  it("passes on the first cut of a major and fails when no release has a tag", () => {
    withRepo((repo) => {
      contract(repo, LINES);
      commit(repo, "untagged");
      changelog(repo, "3.0.0");
      assert.match(checkContract({ repo }).message, /v3\.0\.0 isn't tagged yet/);
      changelog(repo, "3.1.0", "3.0.0");
      assert.throws(
        () => checkContract({ repo }),
        /releases v3\.1\.0 .* none of those tags exists here/,
      );
    });
  });

  it("starts a new file with a new major", () => {
    withRepo((repo) => {
      changelog(repo, "3.0.0");
      contract(repo, LINES);
      commit(repo, "release", "v3.0.0");
      write(repo, "go.mod", "module example.com/proxy/v4\n");
      contract(repo, ["command serve"], 4);
      assert.match(checkContract({ repo }).message, /no stable v4 release/);
    });
  });

  it("fails when the contract file is gone", () => {
    withRepo((repo) => {
      commit(repo, "release", "v3.0.0");
      assert.throws(() => checkContract({ repo }), /app\/contract\/v3\.txt is missing/);
    });
  });

  it("fetches the tag into a shallow checkout", () => {
    withRepo((origin) => {
      changelog(origin, "3.0.0");
      contract(origin, LINES);
      commit(origin, "release", "v3.0.0");
      contract(origin, ["command serve"]);
      commit(origin, "drop lines");
      const parent = mkdtempSync(join(tmpdir(), "sockguard-contract-clone-"));
      try {
        const clone = join(parent, "clone");
        git(parent, "clone", "-q", "--depth=1", "--no-tags", pathToFileURL(origin).href, clone);
        assert.equal(git(clone, "tag", "--list"), "");
        assert.deepEqual(checkContract({ repo: clone, fetch: true }).removed, [
          "reason_code a",
          "reason_code b",
        ]);
      } finally {
        rmSync(parent, { force: true, recursive: true });
      }
    });
  });

  it("fails when origin has none of the released tags", () => {
    withRepo((origin) => {
      changelog(origin, "3.0.1", "3.0.0");
      contract(origin, LINES);
      commit(origin, "untagged");
      git(origin, "remote", "add", "origin", pathToFileURL(origin).href);
      assert.throws(() => checkContract({ repo: origin, fetch: true }), /none of those tags/);
    });
  });

  it("runs in the Shellcheck job, which branch rules require", () => {
    const workflow = readFileSync(resolve(here, "../.github/workflows/ci-verify.yml"), "utf8");
    const job = workflow.slice(
      workflow.indexOf("\n  shellcheck:"),
      workflow.indexOf("\n  codeql:"),
    );
    assert.match(job, /run: node scripts\/verify-contract-frozen\.mjs --fetch\n/);
  });
});
