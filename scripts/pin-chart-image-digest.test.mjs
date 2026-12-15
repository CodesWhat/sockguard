import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { after, describe, it } from "node:test";
import {
  compareSemver,
  normalizeDigest,
  pinChartImageTag,
  readChartAppVersion,
} from "./pin-chart-image-digest.mjs";

const repoRoot = resolve(import.meta.dirname, "..");
const pinScript = resolve(repoRoot, "scripts/pin-chart-image-digest.mjs");
const tempRoot = mkdtempSync(resolve(tmpdir(), "sockguard-chart-pin-"));

after(() => rmSync(tempRoot, { recursive: true, force: true }));

const DIGEST = `sha256:${"a".repeat(64)}`;

const VALUES = [
  "# Default values for the sockguard Helm chart.",
  "",
  "image:",
  "  repository: codeswhat/sockguard",
  "  # Leave empty before publication so the DaemonSet falls back to appVersion.",
  '  tag: ""',
  "  pullPolicy: IfNotPresent",
  "",
  "healthPath: /health",
  "",
].join("\n");

function chartFixture(name, { values = VALUES, appVersion = "2.2.0" } = {}) {
  const dir = resolve(tempRoot, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(resolve(dir, "chart/sockguard"), { recursive: true });
  writeFileSync(resolve(dir, "chart/sockguard/values.yaml"), values);
  writeFileSync(
    resolve(dir, "chart/sockguard/Chart.yaml"),
    `apiVersion: v2\nname: sockguard\nversion: ${appVersion}\nappVersion: "${appVersion}"\n`,
  );
  return dir;
}

function runPin(dir, args) {
  return spawnSync("node", [pinScript, ...args], { cwd: dir, encoding: "utf8" });
}

describe("chart image digest pin", () => {
  it("rejects a digest that is not 64 lowercase hexadecimal characters", () => {
    for (const digest of [
      "sha256:abc",
      `sha256:${"a".repeat(63)}`,
      `sha256:${"a".repeat(65)}`,
      `sha256:${"A".repeat(64)}`,
      `sha512:${"a".repeat(64)}`,
      "",
    ]) {
      assert.throws(
        () => pinChartImageTag({ values: VALUES, appVersion: "2.2.0", version: "2.2.0", digest }),
        /Invalid manifest digest/u,
        `digest ${JSON.stringify(digest)} must be rejected`,
      );
    }
  });

  it("skips without throwing when the version does not match Chart.yaml appVersion", () => {
    const result = pinChartImageTag({
      values: VALUES,
      appVersion: "2.2.0",
      version: "2.3.0",
      digest: DIGEST,
    });

    assert.equal(result.skipped, true);
    assert.equal(result.changed, false);
    assert.equal(result.values, VALUES);
    assert.match(result.reason, /release 2\.3\.0/u);
    assert.match(result.reason, /appVersion "2\.2\.0"/u);
    assert.match(result.reason, /RELEASING\.md/u);

    assert.throws(
      () =>
        pinChartImageTag({ values: VALUES, appVersion: "2.2.0", version: "2.2", digest: DIGEST }),
      /Invalid release version/u,
    );
  });

  it("orders versions by semver precedence", () => {
    const ascending = [
      "1.0.0-alpha",
      "1.0.0-alpha.1",
      "1.0.0-alpha.beta",
      "1.0.0-beta",
      "1.0.0-beta.2",
      "1.0.0-beta.11",
      "1.0.0-rc.1",
      "1.0.0",
      "1.0.1",
      "1.1.0",
      "2.0.0",
    ];
    for (let i = 1; i < ascending.length; i += 1) {
      assert.ok(
        compareSemver(ascending[i - 1], ascending[i]) < 0,
        `${ascending[i - 1]} < ${ascending[i]}`,
      );
      assert.ok(compareSemver(ascending[i], ascending[i - 1]) > 0);
    }
    assert.equal(compareSemver("1.2.3", "1.2.3+build.5"), 0);
    assert.equal(compareSemver("3.5.10", "3.5.9") > 0, true);
    assert.ok(Number.isNaN(compareSemver("main", "1.2.3")));
  });

  it("classifies a skip as older or newer", () => {
    const skip = (appVersion, version) =>
      pinChartImageTag({ values: VALUES, appVersion, version, digest: DIGEST });
    assert.equal(skip("3.5.5", "3.5.6").ordering, "older");
    assert.equal(skip("3.5.7-rc.1", "3.5.6").ordering, "newer");
    assert.equal(skip("3.6.0", "3.5.6").ordering, "newer");
    assert.match(skip("3.5.7-rc.1", "3.5.6").reason, /nothing to pin/u);
    assert.match(skip("3.5.5", "3.5.6").reason, /sync main into the dev branch/u);
    assert.equal(skip("not-semver", "3.5.6").ordering, "older");
  });

  it("rewrites only the image.tag line", () => {
    const result = pinChartImageTag({
      values: VALUES,
      appVersion: "2.2.0",
      version: "v2.2.0",
      digest: DIGEST,
    });

    assert.equal(result.changed, true);
    assert.equal(result.tag, `2.2.0@${DIGEST}`);

    const before = VALUES.split("\n");
    const after = result.values.split("\n");
    assert.equal(after.length, before.length);
    const differing = before.flatMap((line, index) => (line === after[index] ? [] : [index]));
    assert.deepEqual(differing, [5]);
    assert.equal(after[5], `  tag: "2.2.0@${DIGEST}"`);
  });

  it("is a no-op when the pin is already present", () => {
    const pinned = pinChartImageTag({
      values: VALUES,
      appVersion: "2.2.0",
      version: "2.2.0",
      digest: DIGEST,
    }).values;

    const again = pinChartImageTag({
      values: pinned,
      appVersion: "2.2.0",
      version: "2.2.0",
      digest: DIGEST,
    });

    assert.equal(again.changed, false);
    assert.equal(again.values, pinned);
  });

  it("refuses to overwrite an unrelated existing tag", () => {
    const stale = VALUES.replace('tag: ""', `tag: "2.1.0@sha256:${"b".repeat(64)}"`);

    assert.throws(
      () =>
        pinChartImageTag({ values: stale, appVersion: "2.2.0", version: "2.2.0", digest: DIGEST }),
      /Refusing to overwrite image\.tag/u,
    );
  });

  it("refuses a values file without exactly one image.tag line", () => {
    const noTag = VALUES.replace('  tag: ""\n', "");

    assert.throws(
      () =>
        pinChartImageTag({ values: noTag, appVersion: "2.2.0", version: "2.2.0", digest: DIGEST }),
      /Could not find string image\.tag/u,
    );
  });

  it("accepts a bare hex digest and normalizes it", () => {
    assert.equal(normalizeDigest("a".repeat(64)), DIGEST);
    assert.equal(normalizeDigest(` ${DIGEST} `), DIGEST);
  });

  it("reads appVersion out of Chart.yaml", () => {
    assert.equal(readChartAppVersion('name: sockguard\nappVersion: "2.2.0"\n'), "2.2.0");
    assert.throws(() => readChartAppVersion("name: sockguard\n"), /Could not read appVersion/u);
  });

  it("writes the pin and then reports the second run as a no-op", () => {
    const dir = chartFixture("cli");
    const valuesPath = resolve(dir, "chart/sockguard/values.yaml");

    const first = runPin(dir, ["--version", "2.2.0", "--digest", DIGEST]);
    assert.equal(first.status, 0, first.stderr);
    assert.match(first.stdout, /pinned image\.tag to 2\.2\.0@sha256:a{64}/u);
    assert.match(readFileSync(valuesPath, "utf8"), new RegExp(`tag: "2\\.2\\.0@${DIGEST}"`, "u"));

    const second = runPin(dir, ["--version", "2.2.0", "--digest", DIGEST]);
    assert.equal(second.status, 0, second.stderr);
    assert.match(second.stdout, /is already 2\.2\.0@sha256:a{64} -- nothing to write/u);
  });

  it("exits non-zero and leaves the file alone on a bad digest", () => {
    const dir = chartFixture("cli-reject");
    const valuesPath = resolve(dir, "chart/sockguard/values.yaml");

    const badDigest = runPin(dir, ["--version", "2.2.0", "--digest", "sha256:not-hex"]);
    assert.notEqual(badDigest.status, 0);
    assert.match(badDigest.stderr, /Invalid manifest digest/u);

    assert.equal(readFileSync(valuesPath, "utf8"), VALUES);
  });

  it("exits zero with a workflow warning and leaves the file alone on version skew", () => {
    const dir = chartFixture("cli-skew");
    const valuesPath = resolve(dir, "chart/sockguard/values.yaml");

    const skew = runPin(dir, ["--version", "2.3.0", "--digest", DIGEST]);
    assert.equal(skew.status, 0, skew.stderr);
    assert.match(skew.stdout, /^::warning::release 2\.3\.0 but .*declares appVersion "2\.2\.0"/mu);
    assert.match(skew.stdout, /sync main into the dev branch and rerun the pin job/u);
    assert.match(skew.stdout, /RELEASING\.md/u);
    assert.equal(skew.stderr, "");

    assert.equal(readFileSync(valuesPath, "utf8"), VALUES);
  });

  it("reports skipped=true to GITHUB_OUTPUT on version skew and skipped=false otherwise", () => {
    const dir = chartFixture("cli-output");
    const outputPath = resolve(dir, "github-output");
    const env = { ...process.env, GITHUB_OUTPUT: outputPath };
    const run = (version) =>
      spawnSync("node", [pinScript, "--version", version, "--digest", DIGEST], {
        cwd: dir,
        encoding: "utf8",
        env,
      });

    assert.equal(run("2.3.0").status, 0);
    assert.equal(readFileSync(outputPath, "utf8"), "skipped=true\nreason=older\n");

    rmSync(outputPath);
    assert.equal(run("2.1.0").status, 0);
    assert.equal(readFileSync(outputPath, "utf8"), "skipped=true\nreason=newer\n");

    rmSync(outputPath);
    assert.equal(run("2.2.0").status, 0);
    assert.equal(readFileSync(outputPath, "utf8"), "skipped=false\n");

    rmSync(outputPath);
    assert.equal(run("2.2.0").status, 0);
    assert.equal(readFileSync(outputPath, "utf8"), "skipped=false\n");
  });
});
