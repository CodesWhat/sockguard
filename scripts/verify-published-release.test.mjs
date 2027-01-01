import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const scriptPath = resolve(scriptDir, "verify-published-release.sh");

function runVerify(args, env = {}) {
  return spawnSync("bash", [scriptPath, ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

function writeExecutable(path, source) {
  writeFileSync(path, source);
  chmodSync(path, 0o755);
}

function escapeRegExp(source) {
  return source.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

describe("verify-published-release.sh", () => {
  it("prints the resolved plan in dry-run mode", () => {
    const result = runVerify(["--dry-run", "--tag", "v1.2.3"]);

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /release tag:\s+v1\.2\.3/);
    assert.match(result.stdout, /ghcr\.io\/codeswhat\/sockguard:1\.2\.3/);
    assert.match(result.stdout, /docker\.io\/codeswhat\/sockguard:1\.2\.3/);
    assert.match(result.stdout, /quay\.io\/codeswhat\/sockguard:1\.2\.3/);
    assert.match(result.stdout, /sockguard-v1\.2\.3\.tar\.gz/);
  });

  // QA-6 exists to fail the tag when docs/content/docs/verification.mdx and
  // the pipeline drift apart. It can only do that for surfaces it actually
  // exercises: it verified the source tarball alone while the docs also
  // document the per-platform archive, checksums.txt, and provenance, so it
  // would have gone green on all three no matter what they did.
  it("covers the per-platform archive, checksums, and provenance", () => {
    const result = runVerify(["--dry-run", "--tag", "v1.2.3"]);

    assert.equal(result.status, 0, result.stderr);
    // Underscores and no `v`: the compiled GoReleaser archive, NOT the
    // `sockguard-v1.2.3.tar.gz` source snapshot asserted above.
    assert.match(result.stdout, /sockguard_1\.2\.3_linux_amd64\.tar\.gz/u);
    assert.match(result.stdout, /sockguard_1\.2\.3_linux_amd64\.tar\.gz\.sigstore\.json/u);
    assert.match(result.stdout, /checksums\.txt\.sigstore\.json/u);
    assert.match(result.stdout, /sha256sum --check --ignore-missing/u);
    assert.match(result.stdout, /gh attestation verify/u);
  });

  it("covers sigstore bundles without legacy detached assets", () => {
    const result = runVerify(["--dry-run", "--tag", "v1.2.3"]);

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /sockguard-v1\.2\.3\.tar\.gz\.sigstore\.json/u);
    assert.match(result.stdout, /sockguard_1\.2\.3_linux_amd64\.tar\.gz\.sigstore\.json/u);
    assert.match(result.stdout, /checksums\.txt\.sigstore\.json/u);
    assert.match(result.stdout, /cosign verify-blob \\\s+--bundle/u);
    assert.doesNotMatch(result.stdout, /\.tar\.gz\.(?:sig|pem)(?:\s|$)/mu);
    assert.doesNotMatch(result.stdout, /checksums\.txt\.(?:sig|pem)(?:\s|$)/mu);
    assert.doesNotMatch(result.stdout, /--(?:signature|certificate)\s/u);
  });

  it("keeps the v2 release pipeline bundle-only", () => {
    const goreleaser = readFileSync(resolve(repoRoot, "app/.goreleaser.yaml"), "utf8");
    const workflow = readFileSync(
      resolve(repoRoot, ".github/workflows/release-from-tag.yml"),
      "utf8",
    );

    assert.equal(goreleaser.match(/signature: "\$\{artifact\}\.sigstore\.json"/gu)?.length, 2);
    assert.match(workflow, /--bundle "\$\{artifact\}\.sigstore\.json"/u);
    assert.doesNotMatch(goreleaser, /--(?:output-signature|output-certificate)/u);
    assert.doesNotMatch(goreleaser, /--new-bundle-format=false/u);
    assert.doesNotMatch(goreleaser, /signature: "\$\{artifact\}\.(?:sig|pem)"/u);
    assert.doesNotMatch(workflow, /--(?:output-signature|output-certificate)/u);
    assert.doesNotMatch(workflow, /--new-bundle-format=false/u);
    assert.doesNotMatch(workflow, /\$\{artifact\}\.(?:sig|pem)(?:"|\})/u);
  });

  it("executes bundle verification for every published blob", () => {
    const fixtureRoot = mkdtempSync(join(tmpdir(), "sockguard-release-qa-"));
    const binDir = join(fixtureRoot, "bin");
    const callLog = join(fixtureRoot, "calls.log");
    mkdirSync(binDir);

    writeExecutable(
      join(binDir, "cosign"),
      `#!/usr/bin/env bash\nprintf 'cosign %s\\n' "$*" >> "$FAKE_CALL_LOG"\n`,
    );
    writeExecutable(join(binDir, "docker"), "#!/usr/bin/env bash\nexit 0\n");
    writeExecutable(join(binDir, "sha256sum"), "#!/usr/bin/env bash\nexit 0\n");
    writeExecutable(
      join(binDir, "gh"),
      `#!/usr/bin/env bash
set -euo pipefail
printf 'gh %s\\n' "$*" >> "$FAKE_CALL_LOG"
if [ "$1 $2" = "release download" ]; then
  pattern=""
  directory=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --pattern) pattern="$2"; shift 2 ;;
      --dir) directory="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  : > "$directory/$pattern"
fi
`,
    );

    try {
      const result = runVerify(["--tag", "v2.0.0"], {
        FAKE_CALL_LOG: callLog,
        PATH: `${binDir}:${process.env.PATH}`,
      });
      assert.equal(result.status, 0, result.stderr);

      const calls = readFileSync(callLog, "utf8");
      for (const artifact of [
        "sockguard-v2.0.0.tar.gz",
        "sockguard_2.0.0_linux_amd64.tar.gz",
        "checksums.txt",
      ]) {
        assert.match(
          calls,
          new RegExp(
            `cosign verify-blob --bundle ${escapeRegExp(`${artifact}.sigstore.json`)} .* ${escapeRegExp(artifact)}$`,
            "mu",
          ),
        );
      }
    } finally {
      rmSync(fixtureRoot, { force: true, recursive: true });
    }
  });

  // quay.io lagged over 13 minutes on the signature tag in v3.5.5. The stub
  // cosign fails per image, using a counter file per image so each image can
  // have its own failure budget; the fake sleep records waits instead of
  // sleeping.
  function withRegistryFixture(failures, run) {
    const fixtureRoot = mkdtempSync(join(tmpdir(), "sockguard-release-lag-"));
    const binDir = join(fixtureRoot, "bin");
    const callLog = join(fixtureRoot, "calls.log");
    const sleepLog = join(fixtureRoot, "sleeps.log");
    mkdirSync(binDir);
    writeExecutable(
      join(binDir, "cosign"),
      `#!/usr/bin/env bash
set -euo pipefail
last="\${@: -1}"
printf 'cosign %s\\n' "$last" >> "$FAKE_CALL_LOG"
if [ "$1" = "verify" ]; then
  key="$(printf '%s' "$last" | tr -c 'A-Za-z0-9' '_')"
  count_file="$FAKE_FIXTURE_ROOT/count-$key"
  n=0
  [ -e "$count_file" ] && n="$(cat "$count_file")"
  n=$((n + 1))
  printf '%s' "$n" > "$count_file"
  case "$last" in
    quay.io*)
      if [ "$n" -le "$FAKE_QUAY_FAILURES" ]; then
        echo "$FAKE_QUAY_ERROR" >&2
        exit 1
      fi
      ;;
  esac
fi
`,
    );
    writeExecutable(
      join(binDir, "sleep"),
      '#!/usr/bin/env bash\nprintf \'%s\\n\' "$1" >> "$FAKE_SLEEP_LOG"\n',
    );
    writeExecutable(join(binDir, "sha256sum"), "#!/usr/bin/env bash\nexit 0\n");
    writeExecutable(
      join(binDir, "gh"),
      `#!/usr/bin/env bash
if [ "$1 $2" = "release download" ]; then
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --pattern) pattern="$2"; shift 2 ;;
      --dir) directory="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  : > "$directory/$pattern"
fi
`,
    );
    const env = {
      FAKE_CALL_LOG: callLog,
      FAKE_SLEEP_LOG: sleepLog,
      FAKE_FIXTURE_ROOT: fixtureRoot,
      FAKE_QUAY_FAILURES: String(failures.count),
      FAKE_QUAY_ERROR: failures.error,
      PATH: `${binDir}:${process.env.PATH}`,
      SOCKGUARD_VERIFY_STATE_DIR: join(fixtureRoot, "state"),
    };
    const readLog = (path) => {
      try {
        return readFileSync(path, "utf8");
      } catch {
        return "";
      }
    };
    try {
      run({ env, calls: () => readLog(callLog), sleeps: () => readLog(sleepLog) });
    } finally {
      rmSync(fixtureRoot, { force: true, recursive: true });
    }
  }

  it("keeps retrying past 3 attempts while the registry reports no signatures found", () => {
    withRegistryFixture(
      { count: 6, error: "Error: no signatures found" },
      ({ env, calls, sleeps }) => {
        const result = runVerify(["--tag", "v2.0.0"], env);

        assert.equal(result.status, 0, result.stderr);
        const quayCalls = calls()
          .split("\n")
          .filter((line) => line === "cosign quay.io/codeswhat/sockguard:2.0.0");
        assert.equal(quayCalls.length, 7);
        assert.deepEqual(sleeps().trim().split("\n"), ["5", "15", "30", "60", "120", "180"]);
        assert.match(
          result.stderr,
          /no signatures found for quay\.io\/codeswhat\/sockguard:2\.0\.0 yet/u,
        );
      },
    );
  });

  it("gives up after the full backoff when signatures never appear", () => {
    withRegistryFixture({ count: 999, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      const result = runVerify(["--tag", "v2.0.0"], env);

      assert.equal(result.status, 75);
      assert.deepEqual(sleeps().trim().split("\n"), ["5", "15", "30", "60", "120", "180", "240"]);
      assert.match(
        result.stderr,
        /FAIL: cosign verify quay\.io\/codeswhat\/sockguard:2\.0\.0 after 8 attempts/u,
      );
    });
  });

  it("stops waiting at the deadline and exits 75", () => {
    withRegistryFixture({ count: 999, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      const result = runVerify(["--tag", "v2.0.0"], {
        ...env,
        SOCKGUARD_VERIFY_DEADLINE_SECONDS: "0",
      });

      assert.equal(result.status, 75);
      assert.equal(sleeps(), "");
      assert.match(
        result.stderr,
        /FAIL: cosign verify quay\.io\/codeswhat\/sockguard:2\.0\.0 after 1 attempts/u,
      );
    });
  });

  it("measures the deadline from a start recorded by an earlier run in the same state dir", () => {
    withRegistryFixture({ count: 999, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      mkdirSync(env.SOCKGUARD_VERIFY_STATE_DIR, { recursive: true });
      const startedFile = join(env.SOCKGUARD_VERIFY_STATE_DIR, ".verify-started-at");
      writeFileSync(startedFile, `${Math.floor(Date.now() / 1000) - 5000}\n`);
      const result = runVerify(["--tag", "v2.0.0"], env);

      assert.equal(result.status, 75);
      assert.equal(sleeps(), "");
      assert.match(
        result.stderr,
        /FAIL: cosign verify quay\.io\/codeswhat\/sockguard:2\.0\.0 after 1 attempts/u,
      );
    });
  });

  it("replaces a garbage or future start file with now", () => {
    for (const garbage of ["not-a-number\n", `${Math.floor(Date.now() / 1000) + 100000}\n`]) {
      withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
        mkdirSync(env.SOCKGUARD_VERIFY_STATE_DIR, { recursive: true });
        const startedFile = join(env.SOCKGUARD_VERIFY_STATE_DIR, ".verify-started-at");
        writeFileSync(startedFile, garbage);
        const before = Math.floor(Date.now() / 1000);
        const result = runVerify(["--tag", "v2.0.0"], env);

        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
        const rewritten = readFileSync(startedFile, "utf8").trim();
        assert.match(rewritten, /^[0-9]+$/u);
        assert.ok(Number(rewritten) >= before - 1 && Number(rewritten) <= before + 60);
      });
    }
  });

  it("replaces an oversized all-digit start file with now", () => {
    withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      mkdirSync(env.SOCKGUARD_VERIFY_STATE_DIR, { recursive: true });
      const startedFile = join(env.SOCKGUARD_VERIFY_STATE_DIR, ".verify-started-at");
      writeFileSync(startedFile, `${"9".repeat(25)}\n`);
      const before = Math.floor(Date.now() / 1000);
      const result = runVerify(["--tag", "v2.0.0"], env);

      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
      const rewritten = readFileSync(startedFile, "utf8").trim();
      assert.match(rewritten, /^[0-9]{1,11}$/u);
      assert.ok(Number(rewritten) >= before - 1 && Number(rewritten) <= before + 60);
    });
  });

  it("replaces an empty start file with now", () => {
    withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      mkdirSync(env.SOCKGUARD_VERIFY_STATE_DIR, { recursive: true });
      const startedFile = join(env.SOCKGUARD_VERIFY_STATE_DIR, ".verify-started-at");
      writeFileSync(startedFile, "");
      const before = Math.floor(Date.now() / 1000);
      const result = runVerify(["--tag", "v2.0.0"], env);

      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
      const rewritten = readFileSync(startedFile, "utf8").trim();
      assert.match(rewritten, /^[0-9]+$/u);
      assert.ok(Number(rewritten) >= before - 1 && Number(rewritten) <= before + 60);
    });
  });

  it("creates a numeric start file when none exists", () => {
    withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      mkdirSync(env.SOCKGUARD_VERIFY_STATE_DIR, { recursive: true });
      const startedFile = join(env.SOCKGUARD_VERIFY_STATE_DIR, ".verify-started-at");
      const before = Math.floor(Date.now() / 1000);
      const result = runVerify(["--tag", "v2.0.0"], env);

      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
      const created = readFileSync(startedFile, "utf8").trim();
      assert.match(created, /^[0-9]+$/u);
      assert.ok(Number(created) >= before - 1 && Number(created) <= before + 60);
    });
  });

  it("keeps the deadline per run when no state dir is set", () => {
    withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      // With no state dir the script must not try to create one: a guard that
      // let an empty value through would mkdir at the filesystem root and fail.
      const { SOCKGUARD_VERIFY_STATE_DIR: _stateDir, ...rest } = env;
      const result = runVerify(["--tag", "v2.0.0"], { ...rest, RUNNER_TEMP: "" });

      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
    });
  });

  it("treats an empty SOCKGUARD_VERIFY_STATE_DIR with no RUNNER_TEMP as no state dir", () => {
    withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      const result = runVerify(["--tag", "v2.0.0"], {
        ...env,
        SOCKGUARD_VERIFY_STATE_DIR: "",
        RUNNER_TEMP: "",
      });

      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
    });
  });

  it("falls back to RUNNER_TEMP when SOCKGUARD_VERIFY_STATE_DIR is empty", () => {
    withRegistryFixture({ count: 1, error: "Error: no signatures found" }, ({ env, sleeps }) => {
      const runnerTemp = mkdtempSync(join(tmpdir(), "sockguard-runner-temp-"));
      try {
        const runnerState = join(runnerTemp, "sockguard-verify-v2.0.0");
        mkdirSync(runnerState, { recursive: true });
        const result = runVerify(["--tag", "v2.0.0"], {
          ...env,
          SOCKGUARD_VERIFY_STATE_DIR: "",
          RUNNER_TEMP: runnerTemp,
        });

        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(sleeps().trim().split("\n"), ["5"]);
        const created = readFileSync(join(runnerState, ".verify-started-at"), "utf8").trim();
        assert.match(created, /^[0-9]+$/u);
        assert.equal(existsSync(join(env.SOCKGUARD_VERIFY_STATE_DIR, ".verify-started-at")), false);
      } finally {
        rmSync(runnerTemp, { force: true, recursive: true });
      }
    });
  });

  it("rejects a non-numeric deadline", () => {
    const result = runVerify(["--tag", "v2.0.0"], { SOCKGUARD_VERIFY_DEADLINE_SECONDS: "soon" });
    assert.equal(result.status, 2);
    assert.match(result.stderr, /SOCKGUARD_VERIFY_DEADLINE_SECONDS/u);
  });

  it("still fails other errors after 3 attempts", () => {
    withRegistryFixture(
      { count: 999, error: "Error: TLS handshake timeout" },
      ({ env, calls, sleeps }) => {
        const result = runVerify(["--tag", "v2.0.0"], env);

        assert.notEqual(result.status, 0);
        const quayCalls = calls()
          .split("\n")
          .filter((line) => line === "cosign quay.io/codeswhat/sockguard:2.0.0");
        assert.equal(quayCalls.length, 3);
        assert.deepEqual(sleeps().trim().split("\n"), ["5", "5"]);
        assert.match(
          result.stderr,
          /FAIL: cosign verify quay\.io\/codeswhat\/sockguard:2\.0\.0 after 3 attempts/u,
        );
      },
    );
  });

  it("skips images that already verified when the script is rerun", () => {
    withRegistryFixture({ count: 999, error: "Error: TLS handshake timeout" }, ({ env, calls }) => {
      const first = runVerify(["--tag", "v2.0.0"], env);
      assert.notEqual(first.status, 0);
      const before = calls().split("\n");
      assert.equal(
        before.filter((l) => l === "cosign ghcr.io/codeswhat/sockguard:2.0.0").length,
        1,
      );

      const second = runVerify(["--tag", "v2.0.0"], env);
      assert.notEqual(second.status, 0);
      const after = calls().split("\n");
      assert.equal(after.filter((l) => l === "cosign ghcr.io/codeswhat/sockguard:2.0.0").length, 1);
      assert.equal(
        after.filter((l) => l === "cosign docker.io/codeswhat/sockguard:2.0.0").length,
        1,
      );
      assert.equal(after.filter((l) => l === "cosign quay.io/codeswhat/sockguard:2.0.0").length, 6);
      assert.match(
        second.stdout,
        /ghcr\.io\/codeswhat\/sockguard:2\.0\.0 \(already verified in this run, skipping\)/u,
      );
    });
  });

  it("keeps the executable identity contract in the verification guide", () => {
    const docs = readFileSync(resolve(repoRoot, "docs/content/docs/verification.mdx"), "utf8");
    assert.match(
      docs,
      /\^https:\/\/github\.com\/CodesWhat\/sockguard\/\.github\/workflows\/release-from-tag\.yml@refs\/tags\/\.\+\$/u,
    );
    assert.ok(
      docs
        .split("\n")
        .some(
          (line) =>
            line.trim() ===
            "--certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \\",
        ),
    );
    assert.match(docs, /cosign verify-blob \\\s+--bundle/u);
  });

  it("checks archive hashes only after verifying the signed list", () => {
    const docs = readFileSync(resolve(repoRoot, "docs/content/docs/verification.mdx"), "utf8");
    const verification = [
      'cosign verify-blob --bundle "checksums.txt.sigstore.json"',
      "--certificate-identity-regexp '^https://github.com/CodesWhat/sockguard/.github/workflows/release-from-tag.yml@refs/tags/.+$'",
      "--certificate-oidc-issuer 'https://token.actions.githubusercontent.com'",
      '"checksums.txt" &&',
      "sha256sum --check --ignore-missing checksums.txt",
    ].join(" ");
    const commandLines = docs.replaceAll(/\\\n[ \t]+/gu, "").replaceAll(/&&\n[ \t]+/gu, "&& ");
    assert.ok(
      commandLines.split("\n").includes(verification),
      "the checksum example must verify the signed list before checking archive hashes",
    );
  });

  it("documents the v1.7.2 release-asset exception", () => {
    const docs = readFileSync(resolve(repoRoot, "docs/content/docs/verification.mdx"), "utf8");
    const normalizedDocs = docs.replaceAll(/\s+/gu, " ");

    assert.match(
      normalizedDocs,
      /v1\.7\.2 has no GitHub release or release assets because its publish workflow failed/u,
    );
    assert.equal(
      normalizedDocs.match(
        /v1\.7\.2 has no GitHub release or release assets because its publish workflow failed/gu,
      )?.length,
      2,
      "both historical verification callouts must name the v1.7.2 exception",
    );
  });

  it("embeds the documented identity regex and issuer", () => {
    const result = runVerify(["--dry-run", "--tag", "v1.2.3"]);

    assert.equal(result.status, 0, result.stderr);
    // The two strings that *must* match docs/content/docs/verification.mdx.
    assert.match(
      result.stdout,
      /\^https:\/\/github\.com\/CodesWhat\/sockguard\/\.github\/workflows\/release-from-tag\.yml@refs\/tags\/\.\+\$/,
    );
    assert.match(
      result.stdout,
      /^ {2}issuer:\s+https:\/\/token\.actions\.githubusercontent\.com$/m,
    );
  });

  it("lowercases GITHUB_REPOSITORY for the ghcr path", () => {
    // GHCR rejects mixed case in image paths; if someone passes an
    // organization name that contains capitals, the script must
    // normalize it for the ghcr.io tag while leaving the identity regex
    // (which is matched against the workflow run URL) in its original
    // case.
    const result = runVerify(["--dry-run", "--tag", "v0.1.0"], {
      GITHUB_REPOSITORY: "CodesWhat/Sockguard",
    });

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /ghcr\.io\/codeswhat\/sockguard:0\.1\.0/);
    assert.match(
      result.stdout,
      /\^https:\/\/github\.com\/CodesWhat\/Sockguard\/\.github\/workflows\/release-from-tag\.yml@refs\/tags\/\.\+\$/,
    );
  });

  it("requires --tag", () => {
    const result = runVerify(["--dry-run"]);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /--tag .* is required/);
  });

  it("rejects unknown flags", () => {
    const result = runVerify(["--dry-run", "--tag", "v1.2.3", "--bogus"]);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /unknown flag --bogus/);
  });

  it("accepts --tag=value form", () => {
    const result = runVerify(["--dry-run", "--tag=v9.9.9-rc.1"]);

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /release tag:\s+v9\.9\.9-rc\.1/);
    assert.match(result.stdout, /sockguard-v9\.9\.9-rc\.1\.tar\.gz/);
  });
});
