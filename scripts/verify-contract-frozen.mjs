#!/usr/bin/env node
/**
 * Fails when a line of the contract file that the last release shipped is gone.
 *
 * app/contract/vN.txt lists the names operators build on: reason codes,
 * metrics, commands, flags, exit codes, published schemas and their fields. The
 * Go tests keep it matching the code; this keeps it from losing lines within a
 * major version. The file is compared with the same file at the tag of the
 * newest stable vN.x.y section in this checkout's CHANGELOG.md, so a
 * maintenance branch compares with its own last release and not with a newer
 * minor's. As in verify-changelog-released-sections.mjs, a section that has no
 * tag yet is a release being cut, and the tagged one below it is used.
 *
 * Added lines are fine, and so is an output field going from optional to
 * required. A line removed for a security reason is accepted when the file says
 * `removed <line> -- <reason>`. A new major, taken from the module path in
 * go.mod, starts a new file.
 *
 * Tags come from the local repo. CI checks out shallow with no tags, so
 * `--fetch` asks origin which tags exist and fetches only the one it needs
 * (depth 1, blobs on demand).
 *
 * Usage: node scripts/verify-contract-frozen.mjs [--repo <dir>] [--fetch]
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseSections } from "./verify-changelog-released-sections.mjs";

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

/** Returns the facts in a contract file, without comments or blank lines. */
export function contractLines(text) {
  return String(text)
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line !== "" && !line.startsWith("#"));
}

/** Returns the line a `removed <line> -- <reason>` entry names, or null. */
export function removedLine(entry) {
  const line = entry.match(/^removed (.+?) -- +\S.*$/u)?.[1];
  return line && !line.startsWith("removed ") ? line : null;
}

/** Returns the released lines that the current ones no longer account for. */
export function droppedLines(released, current) {
  const have = new Set(current);
  const recorded = new Set(current.map(removedLine).filter(Boolean));
  // An output field that becomes required takes nothing from a reader. The
  // config schema is input, where the same change breaks a writer.
  const kept = (line) =>
    have.has(line) ||
    (/^schema_field (?!sockguard\.schema\.json ).+ optional$/u.test(line) &&
      have.has(line.replace(/optional$/u, "required")));

  return released.filter((line) => {
    if (!line.startsWith("removed ")) {
      return !kept(line) && !recorded.has(line);
    }
    // A released removal stays on record, though its reason can be reworded.
    // It can go once the name is back.
    const original = removedLine(line);
    return original === null ? !have.has(line) : !recorded.has(original) && !kept(original);
  });
}

export function moduleMajor(goMod) {
  const match = String(goMod).match(/^module \S+\/v(\d+)$/mu);
  if (!match) {
    throw new Error("go.mod: the module path has no major version suffix");
  }
  return Number(match[1]);
}

/**
 * Returns the tags of the stable vMAJOR.x.y changelog sections, highest version
 * first. The file is in date order, where a patch to an older minor can sit
 * above a newer minor.
 */
export function releasedTags(changelog, major) {
  const pattern = new RegExp(`^${major}\\.\\d+\\.\\d+$`, "u");
  return parseSections(changelog)
    .map((section) => section.version)
    .filter((version) => pattern.test(version))
    .sort((a, b) => b.localeCompare(a, "en", { numeric: true }))
    .map((version) => `v${version}`);
}

function remoteTags(repo) {
  return git(repo, ["ls-remote", "--tags", "origin"])
    .split("\n")
    .map((line) => line.match(/\trefs\/tags\/([^^]+)$/u)?.[1])
    .filter(Boolean);
}

function localTags(repo) {
  return git(repo, ["tag", "--list"]).split("\n").filter(Boolean);
}

/** Returns `{ removed, message }`; removed is empty when nothing was lost. */
export function checkContract({ repo, fetch = false }) {
  const major = moduleMajor(readFileSync(resolve(repo, "go.mod"), "utf8"));
  const file = `app/contract/v${major}.txt`;
  if (!existsSync(resolve(repo, file))) {
    throw new Error(`${file} is missing`);
  }

  const released = releasedTags(readFileSync(resolve(repo, "CHANGELOG.md"), "utf8"), major);
  if (released.length === 0) {
    return {
      removed: [],
      message: `CHANGELOG.md has no stable v${major} release yet, nothing to compare.`,
    };
  }
  const tags = new Set(fetch ? remoteTags(repo) : localTags(repo));
  const tag = released.find((candidate) => tags.has(candidate));
  if (!tag) {
    // The only section of a new major, not tagged yet, is its first cut.
    if (released.length === 1) {
      return { removed: [], message: `${released[0]} isn't tagged yet, nothing to compare.` };
    }
    throw new Error(
      `CHANGELOG.md releases ${released[0]} and ${released.length - 1} earlier v${major} version(s), but none of those tags exists ${fetch ? "on origin" : "here"}, so there is nothing to compare with`,
    );
  }
  if (fetch && !localTags(repo).includes(tag)) {
    git(repo, [
      "fetch",
      "--depth=1",
      "--filter=blob:none",
      "--no-tags",
      "origin",
      `+refs/tags/${tag}:refs/tags/${tag}`,
    ]);
  }
  if (git(repo, ["ls-tree", "--name-only", `refs/tags/${tag}`, "--", file]).trim() === "") {
    return { removed: [], message: `${tag} has no ${file}, nothing to compare.` };
  }

  const removed = droppedLines(
    contractLines(git(repo, ["show", `refs/tags/${tag}:${file}`])),
    contractLines(readFileSync(resolve(repo, file), "utf8")),
  );
  const message =
    removed.length > 0
      ? `${file} is missing ${removed.length} line(s) that ${tag} shipped.`
      : `${file} accounts for every line ${tag} shipped.`;
  return { removed, message };
}

function parseArgs(argv) {
  const args = { repo: process.cwd(), fetch: false };
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (key === "--fetch") {
      args.fetch = true;
    } else if (key === "--repo") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`Missing value for argument: ${key}`);
      }
      i += 1;
      args.repo = value;
    } else {
      throw new Error(`Unknown argument: ${key}`);
    }
  }
  return args;
}

function main() {
  const { removed, message } = checkContract(parseArgs(process.argv.slice(2)));
  if (removed.length > 0) {
    console.error(`::error::${message}`);
    console.error(removed.map((line) => `  ${line}`).join("\n"));
    console.error(
      '\nThese names are stable within a major version. Restore them, or ship the removal in a new major. A security removal is recorded in the file as "removed <line> -- <reason>". See docs/content/docs/stability.mdx.',
    );
    process.exit(1);
  }
  console.log(message);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
