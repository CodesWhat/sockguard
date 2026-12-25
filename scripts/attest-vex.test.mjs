import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const script = resolve(repoRoot, "scripts/ci/attest-vex.sh");
const predicatePath = resolve(repoRoot, "sockguard.openvex.json");
const vex = JSON.parse(readFileSync(predicatePath, "utf8"));

const DIGEST = `sha256:${"a".repeat(64)}`;
const REPOS = [
  "ghcr.io/codeswhat/sockguard",
  "docker.io/codeswhat/sockguard",
  "quay.io/codeswhat/sockguard",
];
const TAGS = REPOS.flatMap((repo) => ["3.5.17", "3.5", "3", "latest"].map((t) => `${repo}:${t}`));

const envelope = (predicate) => ({
  payloadType: "application/vnd.in-toto+json",
  payload: Buffer.from(
    JSON.stringify({ predicateType: "https://openvex.dev/ns", predicate }),
  ).toString("base64"),
});
const current = envelope(vex);
const stale = envelope({ ...vex, statements: vex.statements.slice(1) });

// attest fails `attestFailures` times; verify-attestation answers from
// `verifications` in order, repeating the last one. null means not found.
const FAKE_COSIGN = `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const state = JSON.parse(fs.readFileSync(process.env.FAKE_COSIGN_STATE, "utf8"));
const save = () => fs.writeFileSync(process.env.FAKE_COSIGN_STATE, JSON.stringify(state));
fs.appendFileSync(process.env.FAKE_COSIGN_LOG, args.join(" ") + "\\n");
if (args[0] === "attest") {
  if (state.attestFailures > 0) {
    state.attestFailures -= 1;
    save();
    process.exit(1);
  }
} else if (args[0] === "verify-attestation") {
  const answer =
    state.verifications.length > 1 ? state.verifications.shift() : state.verifications[0];
  save();
  if (answer === null) {
    process.stderr.write("Error: no matching attestations\\n");
    process.exit(1);
  }
  for (const line of answer) console.log(JSON.stringify(line));
} else {
  process.exit(2);
}
`;

const dirs = [];
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

const run = ({ attestFailures = 0, verifications = [[current]], predicate, env = {} } = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "attest-vex-"));
  dirs.push(dir);
  writeFileSync(join(dir, "cosign"), FAKE_COSIGN);
  chmodSync(join(dir, "cosign"), 0o755);
  writeFileSync(join(dir, "state.json"), JSON.stringify({ attestFailures, verifications }));
  let file = predicatePath;
  if (predicate !== undefined) {
    file = join(dir, "predicate.json");
    writeFileSync(file, predicate);
  }
  const log = join(dir, "calls.log");
  const result = spawnSync("bash", [script, "--predicate", file], {
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${dir}${delimiter}${process.env.PATH}`,
      GITHUB_REPOSITORY: "CodesWhat/sockguard",
      ATTEST_RETRY_SECONDS: "0",
      DIGEST,
      TAGS: TAGS.join("\n"),
      FAKE_COSIGN_STATE: join(dir, "state.json"),
      FAKE_COSIGN_LOG: log,
      ...env,
    },
  });
  const calls = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [];
  return {
    ...result,
    file,
    calls,
    attests: calls.filter((call) => call.startsWith("attest ")),
    verifies: calls.filter((call) => call.startsWith("verify-attestation ")),
  };
};

describe("attest-vex.sh", () => {
  it("attests and verifies each repository once", () => {
    const result = run();
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(
      result.attests,
      REPOS.map(
        (repo) => `attest --yes --type openvex --predicate ${result.file} ${repo}@${DIGEST}`,
      ),
    );
    assert.deepEqual(
      result.verifies,
      REPOS.map(
        (repo) =>
          "verify-attestation --type openvex --certificate-identity-regexp " +
          "^https://github.com/CodesWhat/sockguard/.github/workflows/release-from-tag.yml@refs/tags/.+$ " +
          `--certificate-oidc-issuer https://token.actions.githubusercontent.com ${repo}@${DIGEST}`,
      ),
    );
  });

  it("keeps a registry port", () => {
    const result = run({
      env: { TAGS: "localhost:5000/sockguard:1\nlocalhost:5000/sockguard:latest" },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.attests.length, 1);
    assert.match(result.attests[0], new RegExp(` localhost:5000/sockguard@${DIGEST}$`));
    assert.equal(result.verifies.length, 1);
  });

  it("retries a failed attest", () => {
    const result = run({ attestFailures: 2 });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.attests.length, REPOS.length + 2);
  });

  it("gives up after three failed attests", () => {
    const result = run({ attestFailures: 3 });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /::error::cosign attest failed after 3 attempts/);
    assert.equal(result.attests.length, 3);
    assert.deepEqual(result.verifies, []);
  });

  it("waits for an attestation that shows up late", () => {
    const result = run({ verifications: [null, null, [current]] });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.verifies.length, REPOS.length + 2);
    assert.match(result.stderr, /no matching attestations/);
  });

  it("fails when only a different predicate is attached", () => {
    const result = run({ verifications: [[stale]] });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /::error::OpenVEX attestation verification failed/);
    assert.equal(result.verifies.length, 8);
  });

  it("passes when a stale attestation sits next to the current one", () => {
    const result = run({ verifications: [[stale, current]] });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.verifies.length, REPOS.length);
  });

  const refusals = {
    "a bad digest": { env: { DIGEST: "sha256:abc" } },
    "empty TAGS": { env: { TAGS: "" } },
    "invalid JSON": { predicate: "{" },
    "an empty predicate": { predicate: "" },
  };
  for (const [name, options] of Object.entries(refusals)) {
    it(`refuses ${name} before calling cosign`, () => {
      const result = run(options);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /::error::/);
      assert.deepEqual(result.calls, []);
    });
  }
});

describe("release-from-tag.yml", () => {
  it("attests the OpenVEX file only after the signatures verify", () => {
    const workflow = readFileSync(
      resolve(repoRoot, ".github/workflows/release-from-tag.yml"),
      "utf8",
    );
    const verify = workflow.indexOf("- name: Verify container image signatures\n");
    const attest = workflow.indexOf("- name: Attest OpenVEX to container images\n");
    assert.ok(verify > 0 && attest > verify, "attest step must follow signature verification");
    const step = workflow.slice(attest).split("\n      - name: ")[0];
    assert.match(step, /^ {8}if: steps\.digest\.outputs\.value$/m);
    assert.doesNotMatch(step, /always\(\)/);
    assert.match(
      step,
      /run: bash scripts\/ci\/attest-vex\.sh --predicate sockguard\.openvex\.json$/m,
    );
  });
});
