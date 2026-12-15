#!/usr/bin/env node

// Pins chart/sockguard/values.yaml's image.tag to
// `<appVersion>@sha256:<multi-arch manifest-list digest>` after a stable
// release publishes, the second stage of the two-stage flow RELEASING.md's
// Helm chart section describes. Every cut through v2.2.0 did this by hand
// (#430, #492); release-from-tag.yml's pin-chart-digest job runs this
// instead.
//
// It rewrites exactly the one `tag:` line inside the top-level `image:`
// block, and refuses anything it cannot prove is that: a digest that is not
// 64 lowercase hexadecimal characters, a values file with no single
// image.tag line, and any existing tag other than the empty prepublication
// value, the bare appVersion, or the exact pin it was going to write. A
// version that disagrees with Chart.yaml's appVersion is not a hard error:
// dev can move past the tagged version before this runs, so that case is
// skipped with a `::warning::` and exit 0 rather than failing the release.
// A stable GA's appVersion only reaches the dev branch through the
// main-to-dev sync after the cut, so the skip is the normal state until that
// sync lands. The CLI therefore writes `skipped=true|false` to
// $GITHUB_OUTPUT, and the workflow fails the job on a skip instead of
// reporting a pin that never landed as "already pinned".

import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { extractChartImageConfig } from "./chart-image-tag.mjs";

const DIGEST_PATTERN = /^(?:sha256:)?(?<hex>[0-9a-f]{64})$/u;
const VERSION_PATTERN = /^\d+\.\d+\.\d+$/u;

export function readChartAppVersion(source) {
  const match = String(source ?? "").match(/^appVersion:\s*"([^"]*)"\s*$/mu);
  if (!match) {
    throw new Error("Could not read appVersion from chart/sockguard/Chart.yaml");
  }
  return match[1];
}

export function normalizeDigest(digest) {
  const match = String(digest ?? "")
    .trim()
    .match(DIGEST_PATTERN);
  if (!match?.groups) {
    throw new Error(
      `Invalid manifest digest ${JSON.stringify(String(digest ?? ""))}: expected sha256: followed by 64 lowercase hexadecimal characters`,
    );
  }
  return `sha256:${match.groups.hex}`;
}

export function normalizeVersion(version) {
  const candidate = String(version ?? "")
    .trim()
    .replace(/^v/u, "");
  if (!VERSION_PATTERN.test(candidate)) {
    throw new Error(
      `Invalid release version ${JSON.stringify(String(version ?? ""))}: expected a stable X.Y.Z semver`,
    );
  }
  return candidate;
}

// The single `tag:` entry at the child indent of the top-level `image:`
// block. Anything else -- no match, or more than one -- is refused rather
// than guessed at, because the caller is about to rewrite whichever line
// this returns.
function locateImageTagLine(lines) {
  const found = [];
  let inImageBlock = false;
  let childIndent;

  for (const [index, line] of lines.entries()) {
    const content = line.trimStart();
    if (content === "" || content.startsWith("#")) {
      continue;
    }
    const indent = line.length - content.length;

    if (indent === 0) {
      inImageBlock = /^image\s*:/u.test(content);
      childIndent = undefined;
      continue;
    }
    if (!inImageBlock) {
      continue;
    }

    childIndent ??= indent;
    if (indent !== childIndent) {
      continue;
    }
    if (/^tag\s*:/u.test(content)) {
      found.push(index);
    }
  }

  if (found.length !== 1) {
    throw new Error(
      `Expected exactly one image.tag line in chart/sockguard/values.yaml, found ${found.length}`,
    );
  }
  return found[0];
}

export function pinChartImageTag({ values, appVersion, version, digest }) {
  const releaseVersion = normalizeVersion(version);
  const normalizedDigest = normalizeDigest(digest);

  // Version skew, not an error: dev has moved past the tag (a metadata bump
  // for the next line landed before this release finished), and the caller
  // is expected to skip the pin rather than fail the release. Returning a
  // result instead of throwing keeps this function pure so the CLI wrapper
  // is the one that decides how to report it.
  if (releaseVersion !== appVersion) {
    return {
      values,
      changed: false,
      skipped: true,
      reason: `release ${releaseVersion} but chart/sockguard/Chart.yaml declares appVersion ${JSON.stringify(appVersion)} -- skipping the chart digest pin; sync main into the dev branch and rerun the pin job, or pin by hand per RELEASING.md`,
    };
  }

  const desired = `${releaseVersion}@${normalizedDigest}`;
  const current = extractChartImageConfig(values);

  if (current.tag === desired) {
    return { values, changed: false, tag: desired };
  }
  if (current.tag !== "" && current.tag !== releaseVersion) {
    throw new Error(
      `Refusing to overwrite image.tag ${JSON.stringify(current.tag)}: expected the empty prepublication value, ${releaseVersion}, or ${desired}`,
    );
  }

  const lines = values.split("\n");
  const index = locateImageTagLine(lines);
  const line = lines[index];
  const indent = line.slice(0, line.length - line.trimStart().length);
  const rewritten = [...lines];
  rewritten[index] = `${indent}tag: "${desired}"`;
  const next = rewritten.join("\n");

  // Independent readback through the same parser the chart-image-pin
  // contract uses, so a rewrite that landed on the wrong line fails here
  // instead of being committed.
  const after = extractChartImageConfig(next);
  if (after.tag !== desired || after.repository !== current.repository) {
    throw new Error(`Rewrite did not produce the expected image pin: got ${JSON.stringify(after)}`);
  }

  return { values: next, changed: true, tag: desired };
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!key.startsWith("--")) {
      continue;
    }
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Missing value for argument: ${key}`);
    }
    args[key.slice(2)] = value;
    i += 1;
  }
  return args;
}

function setOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
  }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const valuesPath = args.values ?? "chart/sockguard/values.yaml";
  const chartPath = args.chart ?? "chart/sockguard/Chart.yaml";

  if (!args.version) {
    throw new Error("--version is required");
  }
  if (!args.digest) {
    throw new Error("--digest is required");
  }

  const appVersion = readChartAppVersion(readFileSync(chartPath, "utf8"));
  const result = pinChartImageTag({
    values: readFileSync(valuesPath, "utf8"),
    appVersion,
    version: args.version,
    digest: args.digest,
  });

  if (result.skipped) {
    setOutput("skipped", "true");
    console.log(`::warning::${result.reason}`);
    return;
  }

  setOutput("skipped", "false");

  if (!result.changed) {
    console.log(`${valuesPath}: image.tag is already ${result.tag} -- nothing to write`);
    return;
  }

  writeFileSync(valuesPath, result.values);
  console.log(`${valuesPath}: pinned image.tag to ${result.tag}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
