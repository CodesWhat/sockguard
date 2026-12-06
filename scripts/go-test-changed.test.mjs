import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const realScript = resolve(scriptDir, "ci", "go-test-changed.sh");

// Hooks (lefthook pre-push) export GIT_DIR and friends. Inherited into a
// fixture repo they would point git at the real checkout.
function cleanEnv(extra = {}) {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.startsWith("GIT_") && !key.startsWith("SOCKGUARD_PREPUSH_")) env[key] = value;
  }
  // The org node-ci workflow exports MODULE_DIRECTORY for the Node module;
  // inherited here it would point the script away from the fixture's app/.
  delete env.MODULE_DIRECTORY;
  env.GIT_CONFIG_NOSYSTEM = "1";
  env.GIT_CONFIG_GLOBAL = "/dev/null";
  // The fixture is a standalone module: ignore the runner's Go overrides.
  env.GOFLAGS = "";
  env.GOWORK = "off";
  env.GOTOOLCHAIN = "local";
  return { ...env, ...extra };
}

function git(cwd, ...args) {
  const result = spawnSync(
    "git",
    [
      "-c",
      "user.name=test",
      "-c",
      "user.email=test@example.invalid",
      "-c",
      "commit.gpgsign=false",
      ...args,
    ],
    { cwd, env: cleanEnv(), encoding: "utf8" },
  );
  assert.equal(result.status, 0, `git ${args.join(" ")}: ${result.stderr}`);
  return result.stdout.trim();
}

describe("go-test-changed.sh", () => {
  let dir;

  function write(file, content) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), content);
  }

  function commit(message) {
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", message);
    return git(dir, "rev-parse", "HEAD");
  }

  function run(args = [], env = {}) {
    return spawnSync("bash", [join(dir, "scripts", "ci", "go-test-changed.sh"), ...args], {
      cwd: dir,
      env: cleanEnv(env),
      encoding: "utf8",
      timeout: 120000,
    });
  }

  before(() => {
    dir = mkdtempSync(join(tmpdir(), "go-test-changed-"));
    mkdirSync(join(dir, "scripts", "ci"), { recursive: true });
    copyFileSync(realScript, join(dir, "scripts", "ci", "go-test-changed.sh"));
    write("scripts/ci/go-test.sh", "#!/usr/bin/env bash\necho FULL-SUITE-RAN\n");
    chmodSync(join(dir, "scripts", "ci", "go-test.sh"), 0o755);
    git(dir, "init", "-q", "-b", "main");
    write("go.mod", "module example.test\n\ngo 1.21\n");
    for (const pkg of ["a", "b"]) {
      write(`app/internal/${pkg}/${pkg}.go`, `package ${pkg}\n\nfunc F() int { return 1 }\n`);
      write(
        `app/internal/${pkg}/${pkg}_test.go`,
        `package ${pkg}\n\nimport "testing"\n\nfunc TestF(t *testing.T) {\n\tif F() != 1 {\n\t\tt.Fatal("bad")\n\t}\n}\n`,
      );
    }
    write("README.md", "v0\n");
    const root = commit("root");
    git(dir, "update-ref", "refs/remotes/origin/main", root);

    // A dev line ahead of main: a branch cut from it is closer to dev than main.
    write("app/internal/b/extra.go", "package b\n\nfunc G() int { return 2 }\n");
    const dev = commit("dev work");
    git(dir, "update-ref", "refs/remotes/origin/dev/v1", dev);
  });

  after(() => rmSync(dir, { recursive: true, force: true }));

  it("maps files, including testdata, to their packages and picks the closest base", () => {
    write("app/internal/a/testdata/fuzz/FuzzX/seed", "go test fuzz v1\n");
    write("app/internal/a/a.go", "package a\n\nfunc F() int { return 1 }\n\n// changed\n");
    commit("touch a");
    const result = run(["--list"]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "./internal/a\n");
    assert.match(result.stderr, /base origin\/dev\/v1 /);
  });

  it("honors SOCKGUARD_PREPUSH_BASE", () => {
    const result = run(["--list"], { SOCKGUARD_PREPUSH_BASE: "origin/main" });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "./internal/a\n./internal/b\n");
    assert.match(result.stderr, /base origin\/main /);
  });

  it("prints changed files for the snapshot skip check", () => {
    const result = run(["--files"]);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.stdout.trim().split("\n").sort(), [
      "app/internal/a/a.go",
      "app/internal/a/testdata/fuzz/FuzzX/seed",
    ]);
  });

  it("race-tests only the changed packages and lists them", () => {
    const result = run();
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /packages:\n {2}\.\/internal\/a\n/);
    assert.doesNotMatch(result.stderr, /internal\/b/);
    assert.match(result.stdout, /ok\s+example\.test\/app\/internal\/a/);
    assert.doesNotMatch(result.stdout, /internal\/b/);
  });

  it("skips with exit 0 when no Go package changed", () => {
    write("README.md", "v1\n");
    const base = commit("docs only");
    const result = run([], { SOCKGUARD_PREPUSH_BASE: base });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /no Go package changes/);
    assert.equal(result.stdout, "");
  });

  it("ignores files under a nested module", () => {
    write("app/nested/go.mod", "module example.test/app/nested\n\ngo 1.21\n");
    write("app/nested/deep/n.go", "package deep\n\nfunc F() int { return 1 }\n");
    const base = git(dir, "rev-parse", "HEAD");
    commit("nested module");
    const list = run(["--list"], { SOCKGUARD_PREPUSH_BASE: base });
    assert.equal(list.status, 0, list.stderr);
    assert.equal(list.stdout, "");
    const result = run([], { SOCKGUARD_PREPUSH_BASE: base });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /no Go package changes/);
  });

  it("compiles every package when go.mod changes", () => {
    write("go.mod", "module example.test\n\ngo 1.21\n\n// bumped\n");
    const base = git(dir, "rev-parse", "HEAD");
    commit("bump go.mod");
    const result = run([], { SOCKGUARD_PREPUSH_BASE: base });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /go\.mod\/go\.sum changed, compiling every package/);
    assert.match(result.stdout, /example\.test\/app\/internal\/a\s+(\(cached\)|[\d.]+s)?/);
    assert.match(result.stdout, /example\.test\/app\/internal\/b/);
  });

  it("keeps a package when go list cannot run at all", (t) => {
    const bin = mkdtempSync(join(tmpdir(), "go-test-changed-bin-"));
    t.after(() => rmSync(bin, { recursive: true, force: true }));
    writeFileSync(join(bin, "go"), "#!/bin/sh\necho 'go: toolchain unavailable' >&2\nexit 1\n");
    chmodSync(join(bin, "go"), 0o755);
    const result = run(["--list"], {
      SOCKGUARD_PREPUSH_BASE: "origin/main",
      PATH: `${bin}:${process.env.PATH}`,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "./internal/a\n./internal/b\n");
  });

  it("drops a directory whose files are all excluded by build constraints", (t) => {
    const bin = mkdtempSync(join(tmpdir(), "go-test-changed-bin-"));
    t.after(() => rmSync(bin, { recursive: true, force: true }));
    writeFileSync(
      join(bin, "go"),
      "#!/bin/sh\necho 'package x: build constraints exclude all Go files in x' >&2\nexit 1\n",
    );
    chmodSync(join(bin, "go"), 0o755);
    const result = run(["--list"], {
      SOCKGUARD_PREPUSH_BASE: "origin/main",
      PATH: `${bin}:${process.env.PATH}`,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "");
  });

  it("falls back to the whole module when there is no usable base", () => {
    const result = run(["--list"], { SOCKGUARD_PREPUSH_BASE: "origin/does-not-exist" });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "./...\n");
  });

  it("runs the full go-test.sh when SOCKGUARD_PREPUSH_FULL=1", () => {
    const result = run([], { SOCKGUARD_PREPUSH_FULL: "1" });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /FULL-SUITE-RAN/);
  });
});
