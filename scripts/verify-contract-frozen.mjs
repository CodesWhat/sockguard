#!/usr/bin/env node
/**
 * Fails when a line of the contract file that a stable release shipped is gone.
 *
 * app/contract/vN.txt lists the names operators build on: reason codes,
 * metrics, commands, flags, exit codes and published schemas. The Go tests keep
 * it matching the code; this keeps it from losing lines within a major version.
 * The file is compared with the same file at the latest stable vN.x.y tag.
 * Added lines are fine. A new major, taken from the module path in go.mod,
 * starts a new file.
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

export function moduleMajor(goMod) {
  const match = String(goMod).match(/^module \S+\/v(\d+)$/mu);
  if (!match) {
    throw new Error("go.mod: the module path has no major version suffix");
  }
  return Number(match[1]);
}

/** Returns the highest vMAJOR.x.y tag that isn't a prerelease, or null. */
export function latestStableTag(tags, major) {
  const pattern = new RegExp(`^v${major}\\.(\\d+)\\.(\\d+)$`, "u");
  let latest = null;
  for (const tag of tags) {
    const match = tag.match(pattern);
    if (!match) {
      continue;
    }
    const [minor, patch] = [Number(match[1]), Number(match[2])];
    if (!latest || minor > latest.minor || (minor === latest.minor && patch > latest.patch)) {
      latest = { tag, minor, patch };
    }
  }
  return latest?.tag ?? null;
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

  const tags = fetch ? remoteTags(repo) : localTags(repo);
  if (fetch && tags.length === 0) {
    throw new Error("origin lists no tags, so there is nothing to compare with");
  }
  const tag = latestStableTag(tags, major);
  if (!tag) {
    return { removed: [], message: `No stable v${major} release yet, nothing to compare.` };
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

  const current = new Set(contractLines(readFileSync(resolve(repo, file), "utf8")));
  const removed = contractLines(git(repo, ["show", `refs/tags/${tag}:${file}`])).filter(
    (line) => !current.has(line),
  );
  const message =
    removed.length > 0
      ? `${file} is missing ${removed.length} line(s) that ${tag} shipped.`
      : `${file} keeps every line ${tag} shipped.`;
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
      "\nThese names are stable within a major version. Restore them, or ship the removal in a new major. See docs/content/docs/stability.mdx.",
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
