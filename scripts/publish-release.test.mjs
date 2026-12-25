import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const script = resolve(repoRoot, "scripts/ci/publish-release.sh");
const goreleaserConfig = readFileSync(resolve(repoRoot, "app/.goreleaser.yaml"), "utf8");

// The archive platforms GoReleaser builds: goos x goarch minus ignores.
const configPlatforms = () => {
  const list = (key) => {
    const block = goreleaserConfig.match(new RegExp(`^ {4}${key}:\\n((?: {6}- \\w+\\n)+)`, "m"));
    assert.ok(block, `.goreleaser.yaml must list ${key}`);
    return block[1].match(/\w+$/gm);
  };
  const ignored = [...goreleaserConfig.matchAll(/^ {6}- goos: (\w+)\n {8}goarch: (\w+)$/gm)].map(
    ([, os, arch]) => `${os}_${arch}`,
  );
  return list("goos")
    .flatMap((os) => list("goarch").map((arch) => `${os}_${arch}`))
    .filter((platform) => !ignored.includes(platform));
};

const TAG = "v3.5.16";
const expectedNames = (tag = TAG) => [
  "checksums.txt",
  "checksums.txt.sigstore.json",
  ...["", ".sha256", ".sigstore.json", ".intoto.jsonl"].map(
    (suffix) => `sockguard-${tag}.tar.gz${suffix}`,
  ),
  ...configPlatforms().flatMap((platform) =>
    ["", ".cyclonedx.json", ".sigstore.json"].map(
      (suffix) => `sockguard_${tag.slice(1)}_${platform}.tar.gz${suffix}`,
    ),
  ),
];
const assets = (names = expectedNames()) =>
  names.map((name) => ({ name, state: "uploaded", size: 10 }));

// Answers the three gh calls the script makes from a JSON state file.
const FAKE_GH = `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const state = JSON.parse(fs.readFileSync(process.env.FAKE_GH_STATE, "utf8"));
fs.appendFileSync(process.env.FAKE_GH_LOG, args.join(" ") + "\\n");
if (args[0] === "api" && args[1].endsWith("/releases/latest")) {
  const status = state.latestStatus ?? (state.latestTag ? 200 : 404);
  if (status !== 200) {
    process.stderr.write("gh: failed (HTTP " + status + ")\\n");
    process.exit(1);
  }
  console.log(JSON.stringify({ tag_name: state.latestTag }));
} else if (args[0] === "api") {
  const status = state.apiStatus ?? (state.isDraft ? 404 : 200);
  if (status !== 200) {
    process.stderr.write("gh: failed (HTTP " + status + ")\\n");
    process.exit(1);
  }
  console.log(JSON.stringify({ immutable: state.immutable ?? false }));
} else if (args[1] === "view") {
  console.log(JSON.stringify({ isDraft: state.isDraft, assets: state.assets }));
} else if (args[1] === "edit") {
  fs.writeFileSync(process.env.FAKE_GH_STATE, JSON.stringify({ ...state, isDraft: false }));
} else {
  process.exit(2);
}
`;

const dirs = [];
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

const run = (args, state = {}, env = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "publish-release-"));
  dirs.push(dir);
  writeFileSync(join(dir, "gh"), FAKE_GH);
  chmodSync(join(dir, "gh"), 0o755);
  writeFileSync(join(dir, "state.json"), JSON.stringify(state));
  const log = join(dir, "calls.log");
  const result = spawnSync("bash", [script, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${dir}${delimiter}${process.env.PATH}`,
      GITHUB_REPOSITORY: "CodesWhat/sockguard",
      PUBLISH_RETRY_SECONDS: "0",
      REQUIRE_IMMUTABLE: "",
      FAKE_GH_STATE: join(dir, "state.json"),
      FAKE_GH_LOG: log,
      ...env,
    },
  });
  const calls = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [];
  return { ...result, calls, edits: calls.filter((call) => call.startsWith("release edit")) };
};

describe("publish-release.sh guard", () => {
  const guard = (apiStatus, state = {}, latest = "true") =>
    run(["guard", "--tag", TAG, "--latest", latest], { apiStatus, ...state });

  it("passes when no published release exists", () => {
    const result = guard(404);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.calls, [
      `api repos/CodesWhat/sockguard/releases/tags/${TAG}`,
      "api repos/CodesWhat/sockguard/releases/latest",
    ]);
  });

  it("refuses to rebuild a release that a newer one has overtaken", () => {
    const result = guard(404, { latestTag: "v3.5.17" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /::error::v3\.5\.17 is already out/);
  });

  it("allows an older latest, and any latest for a tag that won't be latest", () => {
    assert.equal(guard(404, { latestTag: "v3.5.15" }).status, 0);
    const maintenance = guard(404, { latestTag: "v3.6.0" }, "false");
    assert.equal(maintenance.status, 0, maintenance.stderr);
  });

  it("fails closed when the current latest can't be read", () => {
    const result = guard(404, { latestStatus: 500 });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Could not read the current latest release/);
  });

  it("fails once the release is published", () => {
    const result = guard(200);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /::error::.*Do not rerun this job after publication/);
  });

  for (const status of [500, 403]) {
    it(`fails closed on HTTP ${status} after retrying`, () => {
      const result = guard(status);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /::error::Could not tell whether/);
      assert.equal(result.calls.length, 5);
    });
  }
});

describe("publish-release.sh publish", () => {
  const publish = (state, env, latest = "true") =>
    run(["publish", "--tag", TAG, "--latest", latest], { isDraft: true, ...state }, env);

  it("expects 21 assets for the platforms .goreleaser.yaml builds", () => {
    assert.equal(expectedNames().length, 21);
    const declared = readFileSync(script, "utf8").match(/^PLATFORMS="([^"]+)"$/m)[1];
    assert.deepEqual(declared.split(" ").sort(), configPlatforms().sort());
  });

  for (const latest of ["true", "false"]) {
    it(`publishes a complete draft with --latest=${latest}`, () => {
      const result = publish({ assets: assets() }, {}, latest);
      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(result.edits, [
        `release edit ${TAG} --repo CodesWhat/sockguard --draft=false --latest=${latest} --tag ${TAG} --verify-tag`,
      ]);
      assert.match(result.stdout, /is published \(immutable: false\)/);
    });
  }

  for (const [latestTag, expected] of [
    ["v3.5.15", "true"],
    ["v3.5.9", "true"],
    ["v3.5.17", "false"],
    ["v3.10.0", "false"],
  ]) {
    it(`passes --latest=${expected} when ${latestTag} is the current latest`, () => {
      const result = publish({ assets: assets(), latestTag });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.edits.length, 1);
      assert.match(result.edits[0], new RegExp(`--latest=${expected} `));
    });
  }

  it("leaves the draft alone when the current latest can't be read", () => {
    const result = publish({ assets: assets(), latestStatus: 500 });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Could not read the current latest release/);
    assert.deepEqual(result.edits, []);
  });

  const refusals = {
    "a missing asset": [assets(expectedNames().slice(1)), /Missing assets:\nchecksums\.txt\n/],
    "an unexpected asset": [
      assets([...expectedNames(), "stray.bin"]),
      /Unexpected assets:\nstray\.bin\n/,
    ],
    "a zero-size asset": [
      assets().map((asset, i) => (i === 0 ? { ...asset, size: 0 } : asset)),
      /checksums\.txt state=uploaded size=0/,
    ],
    "an asset that is not uploaded": [
      assets().map((asset, i) => (i === 0 ? { ...asset, state: "starter" } : asset)),
      /checksums\.txt state=starter/,
    ],
  };
  for (const [name, [attached, message]] of Object.entries(refusals)) {
    it(`refuses ${name} and never edits the release`, () => {
      const result = publish({ assets: attached });
      assert.equal(result.status, 1);
      assert.match(result.stderr, message);
      assert.deepEqual(result.edits, []);
    });
  }

  it("does not edit a release that is already published", () => {
    const result = publish({ isDraft: false, assets: assets() });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.edits, []);
  });

  it("requires immutability only when REQUIRE_IMMUTABLE is true", () => {
    const env = { REQUIRE_IMMUTABLE: "true" };
    const mutable = publish({ assets: assets(), immutable: false }, env);
    assert.equal(mutable.status, 1);
    assert.match(mutable.stderr, /immutable is false/);
    const immutable = publish({ assets: assets(), immutable: true }, env);
    assert.equal(immutable.status, 0, immutable.stderr);
  });

  it("rejects a --latest value other than true or false", () => {
    const result = publish({ assets: assets() }, {}, "legacy");
    assert.equal(result.status, 1);
    assert.match(result.stderr, /--latest must be true or false/);
    assert.deepEqual(result.calls, []);
  });
});
