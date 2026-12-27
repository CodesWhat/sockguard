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
  latestStableTag,
  moduleMajor,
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
  it("reads facts, the module major and the latest stable tag", () => {
    assert.deepEqual(contractLines("# c\n\ncommand serve\r\nreason_code a\n"), [
      "command serve",
      "reason_code a",
    ]);
    assert.equal(moduleMajor("module example.com/proxy/v12\n\ngo 1.27\n"), 12);
    assert.throws(() => moduleMajor("module example.com/proxy\n"), /major version/);
    assert.equal(
      latestStableTag(["v3.9.9", "v3.10.0", "v3.11.0-rc.1", "v4.0.0", "v2.99.0", "helm-3"], 3),
      "v3.10.0",
    );
    assert.equal(latestStableTag(["v3.0.0-rc.1"], 3), null);
  });

  it("passes before the major has a stable release", () => {
    withRepo((repo) => {
      contract(repo, LINES);
      commit(repo, "rc", "v3.0.0-rc.1");
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, []);
      assert.match(result.message, /No stable v3 release/);
    });
  });

  it("passes when the latest stable tag has no contract file", () => {
    withRepo((repo) => {
      commit(repo, "release", "v3.0.0");
      contract(repo, LINES);
      const result = checkContract({ repo });
      assert.deepEqual(result.removed, []);
      assert.match(result.message, /v3\.0\.0 has no app\/contract\/v3\.txt/);
    });
  });

  it("allows added lines and comment changes", () => {
    withRepo((repo) => {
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

  it("compares with the newest stable tag, not a prerelease or an older one", () => {
    withRepo((repo) => {
      contract(repo, ["reason_code old"]);
      commit(repo, "3.0", "v3.0.0");
      contract(repo, ["reason_code kept"]);
      commit(repo, "3.1", "v3.1.0");
      contract(repo, ["reason_code kept", "reason_code candidate"]);
      commit(repo, "3.2 rc", "v3.2.0-rc.1");
      contract(repo, ["reason_code kept"]);
      assert.deepEqual(checkContract({ repo }).removed, []);
    });
  });

  it("starts a new file with a new major", () => {
    withRepo((repo) => {
      contract(repo, LINES);
      commit(repo, "release", "v3.0.0");
      write(repo, "go.mod", "module example.com/proxy/v4\n");
      contract(repo, ["command serve"], 4);
      assert.match(checkContract({ repo }).message, /No stable v4 release/);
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

  it("fails when origin lists no tags", () => {
    withRepo((origin) => {
      contract(origin, LINES);
      commit(origin, "untagged");
      git(origin, "remote", "add", "origin", pathToFileURL(origin).href);
      assert.throws(() => checkContract({ repo: origin, fetch: true }), /no tags/);
    });
  });

  it("runs as a step of the CHANGELOG job in CI", () => {
    const workflow = readFileSync(resolve(here, "../.github/workflows/ci-verify.yml"), "utf8");
    const job = workflow.slice(
      workflow.indexOf("\n  changelog-released-sections:"),
      workflow.indexOf("\n  shellcheck:"),
    );
    assert.match(job, /run: node scripts\/verify-contract-frozen\.mjs --fetch\n/);
  });
});
