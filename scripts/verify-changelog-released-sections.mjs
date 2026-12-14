#!/usr/bin/env node
/**
 * Fails when a released CHANGELOG section no longer matches what its tag shipped.
 *
 * After the v3.5.5-rc.1 cut, entries for later work kept landing under the
 * `## [3.5.5-rc.1]` heading on dev/v3.5 through branch merges, so that section
 * stopped describing the tagged release. A tag is immutable, so the section
 * body in CHANGELOG.md must stay byte-for-byte what `git show vTAG:CHANGELOG.md`
 * holds. Work that lands after a cut belongs under `## [Unreleased]`.
 *
 * Scope: only the newest CHECKED_SECTIONS (default 3) `## [X.Y.Z...]` sections
 * that have a tag, in CHANGELOG order. Older sections can be edited legitimately
 * after release (a link fix, a typo), and the drift this catches happens right
 * after a cut, so the newest few tags are where the risk is. `--limit 0` checks
 * every tagged section.
 *
 * Tags come from the local repo. CI checks out shallow with no tags, so
 * `--fetch` asks origin which of the needed tags exist and fetches only those
 * (depth 1, blobs on demand) before comparing.
 *
 * Usage: node scripts/verify-changelog-released-sections.mjs
 *          [--file CHANGELOG.md] [--repo <dir>] [--limit N] [--fetch]
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const DEFAULT_LIMIT = 3;

// A pre-push hook sets GIT_DIR and friends; they must not redirect these calls.
function gitEnv() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.startsWith("GIT_")) {
      delete env[key];
    }
  }
  return env;
}

function git(repo, args) {
  return execFileSync("git", ["-C", repo, ...args], {
    encoding: "utf8",
    env: gitEnv(),
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
}

/** Splits a changelog into `{ version, body }` sections, body excluding the heading line. */
export function parseSections(changelog) {
  const sections = [];
  const lines = String(changelog ?? "").split("\n");
  let current = null;
  for (const line of lines) {
    const heading = line.match(/^##\s+\[([^\]]+)\]/u);
    if (heading) {
      current = { version: heading[1].trim(), body: [] };
      sections.push(current);
    } else if (current) {
      current.body.push(line);
    }
  }
  return sections.map((section) => ({
    version: section.version,
    body: section.body.join("\n").trim(),
  }));
}

export function firstDifference(expected, actual) {
  const a = expected.split("\n");
  const b = actual.split("\n");
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    if (a[i] !== b[i]) {
      return { line: i + 1, tagged: a[i], current: b[i] };
    }
  }
  return null;
}

const VERSION_PATTERN = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/u;

function localTagExists(repo, tag) {
  try {
    git(repo, ["rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

function fetchRemoteTags(repo, tags) {
  const listing = git(repo, ["ls-remote", "--tags", "origin"]);
  const remote = new Set();
  for (const line of listing.split("\n")) {
    const match = line.match(/\trefs\/tags\/([^^]+)$/u);
    if (match) {
      remote.add(match[1]);
    }
  }
  const wanted = tags.filter((tag) => remote.has(tag) && !localTagExists(repo, tag));
  for (const tag of wanted) {
    git(repo, [
      "fetch",
      "--depth=1",
      "--filter=blob:none",
      "--no-tags",
      "origin",
      `+refs/tags/${tag}:refs/tags/${tag}`,
    ]);
  }
}

/**
 * Returns a list of problems, empty when every checked section matches its tag.
 */
export function checkReleasedSections({
  repo,
  file = "CHANGELOG.md",
  limit = DEFAULT_LIMIT,
  fetch = false,
}) {
  const changelog = readFileSync(resolve(repo, file), "utf8");
  const sections = parseSections(changelog).filter((s) => VERSION_PATTERN.test(s.version));

  if (fetch) {
    const candidates = limit > 0 ? sections.slice(0, limit + 3) : sections;
    fetchRemoteTags(
      repo,
      candidates.map((s) => `v${s.version}`),
    );
  }

  const tagged = sections.filter((s) => localTagExists(repo, `v${s.version}`));
  const checked = limit > 0 ? tagged.slice(0, limit) : tagged;
  const problems = [];
  if (fetch && sections.length > 0 && checked.length === 0) {
    problems.push(
      `${file} has ${sections.length} versioned section(s) but none has a tag to check after fetching from origin. The tag fetch likely failed or origin has no matching tags.`,
    );
  }
  for (const section of checked) {
    const tag = `v${section.version}`;
    let tagChangelog;
    try {
      tagChangelog = git(repo, ["show", `${tag}:${file}`]);
    } catch {
      problems.push(
        `${file} does not exist at ${tag}, so section [${section.version}] cannot be compared`,
      );
      continue;
    }
    const tagSection = parseSections(tagChangelog).find((s) => s.version === section.version);
    if (!tagSection) {
      problems.push(`${tag}:${file} has no [${section.version}] section to compare against`);
      continue;
    }
    const diff = firstDifference(tagSection.body, section.body);
    if (diff) {
      problems.push(
        `${file} section [${section.version}] differs from ${tag}:${file}. First differing line is ${diff.line} of the section body.\n` +
          `  in ${tag}: ${JSON.stringify(diff.tagged ?? "(end of section)")}\n` +
          `  in tree:  ${JSON.stringify(diff.current ?? "(end of section)")}`,
      );
    }
  }
  return { problems, checked: checked.map((s) => s.version) };
}

function parseArgs(argv) {
  const args = { file: "CHANGELOG.md", repo: process.cwd(), limit: DEFAULT_LIMIT, fetch: false };
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (key === "--fetch") {
      args.fetch = true;
    } else if (key === "--file" || key === "--repo" || key === "--limit") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`Missing value for argument: ${key}`);
      }
      i += 1;
      if (key === "--limit") {
        args.limit = Number(value);
        if (!Number.isInteger(args.limit) || args.limit < 0) {
          throw new Error("--limit must be a non-negative integer");
        }
      } else {
        args[key.slice(2)] = value;
      }
    } else {
      throw new Error(`Unknown argument: ${key}`);
    }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const { problems, checked } = checkReleasedSections(args);
  if (problems.length > 0) {
    for (const problem of problems) {
      const [summary, ...detail] = problem.split("\n");
      console.error(`::error::${summary}`);
      if (detail.length > 0) {
        console.error(detail.join("\n"));
      }
    }
    console.error(
      "\nA released section must stay as its tag shipped it. Move entries for work that landed after the cut under `## [Unreleased]`.",
    );
    process.exit(1);
  }
  console.log(
    `CHANGELOG released sections match their tags (${checked.length > 0 ? checked.join(", ") : "no tagged sections found"}).`,
  );
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
