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
// sync lands. The CLI therefore writes `skipped=true|false` (plus
// `reason=older|newer` on a skip) to $GITHUB_OUTPUT, and the workflow fails
// the job when dev is older instead of reporting a pin that never landed as "already pinned".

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

const SEMVER_PATTERN =
  /^(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?:-(?<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/u;

// Semver precedence (build metadata ignored; a prerelease sorts below its
// release). Returns a negative, zero or positive number, or NaN when either
// side is not semver. Small on purpose: this script takes no dependencies.
export function compareSemver(a, b) {
  const left = String(a ?? "").match(SEMVER_PATTERN)?.groups;
  const right = String(b ?? "").match(SEMVER_PATTERN)?.groups;
  if (!left || !right) {
    return Number.NaN;
  }
  for (const key of ["major", "minor", "patch"]) {
    const diff = Number(left[key]) - Number(right[key]);
    if (diff !== 0) {
      return diff;
    }
  }
  if (left.pre === undefined || right.pre === undefined) {
    return (left.pre === undefined ? 1 : 0) - (right.pre === undefined ? 1 : 0);
  }
  const leftIds = left.pre.split(".");
  const rightIds = right.pre.split(".");
  for (let i = 0; i < Math.max(leftIds.length, rightIds.length); i += 1) {
    const l = leftIds[i];
    const r = rightIds[i];
    if (l === undefined) {
      return -1;
    }
    if (r === undefined) {
      return 1;
    }
    const lNum = /^\d+$/u.test(l);
    const rNum = /^\d+$/u.test(r);
    if (lNum && rNum) {
      const diff = Number(l) - Number(r);
      if (diff !== 0) {
        return diff;
      }
    } else if (lNum !== rNum) {
      return lNum ? -1 : 1;
    } else if (l !== r) {
      return l < r ? -1 : 1;
    }
  }
  return 0;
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
    // `newer`: dev's chart is already past this release (say 3.5.7-rc.1 while
    // 3.5.6 publishes), so there is nothing to pin and no sync will change
    // that. `older`: dev still declares a previous version because the
    // main-to-dev sync has not landed. An unparseable appVersion counts as
    // older, which fails loudly rather than hiding a pin that never landed.
    const ordering = compareSemver(appVersion, releaseVersion) > 0 ? "newer" : "older";
    const reason =
      ordering === "newer"
        ? `release ${releaseVersion} but chart/sockguard/Chart.yaml declares appVersion ${JSON.stringify(appVersion)}, which is newer -- the dev branch has already moved past this release, so there is nothing to pin; pin by hand per RELEASING.md if one is still wanted`
        : `release ${releaseVersion} but chart/sockguard/Chart.yaml declares appVersion ${JSON.stringify(appVersion)}, which is older -- skipping the chart digest pin; sync main into the dev branch and rerun the pin job, or pin by hand per RELEASING.md`;
    return { values, changed: false, skipped: true, ordering, reason };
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
    setOutput("reason", result.ordering);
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
