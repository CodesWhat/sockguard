import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

// A git hook exports GIT_DIR and friends, which would point ls-files elsewhere.
const env = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")),
);
const tracked = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, env, encoding: "utf8" })
  .split("\0")
  .filter(Boolean);
const scanned = tracked.filter(
  (path) =>
    /^(\.github\/|scripts\/|\.qlty\/|lefthook\.yml$)|(^|\/)Dockerfile$/u.test(path) &&
    !/\.(test\.mjs|md|svg|png)$/u.test(path),
);
const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

// Each pattern captures the pinned version in a group named "version".
const PIN_PATTERNS = [
  // FOO_VERSION: v1.2.3, FOO_VERSION="1.2.3", ${FOO_VERSION:-1.2}
  /\b[A-Z][A-Z0-9_]*VERSION(?::-|=|:[ \t]*)["']?(?<version>v?\d+\.\d+(?:\.\d+)?)/dg,
  // Action inputs such as grype-version and cosign-release.
  /\b[a-z][a-z0-9-]*-(?:version|release):[ \t]*["']?(?<version>v?\d+\.\d+(?:\.\d+)?)/dg,
  /\bgo (?:run|install)[ \t]+["']?[\w./-]+@(?<version>v\d+\.\d+\.\d+)/dg,
  // Any variable holding a namespaced image, whatever its name.
  /\b[A-Za-z_]\w*=["']?(?:\$\{\w+:-)?[\w.-]+(?:\/[\w.-]+)+:(?<version>v?\d+(?:\.\d+)*)/dg,
  // Image tags held in a known variable, an image: key or a docker command.
  /(?:(?:IMAGE\w*|image|probe|consumer|agent)(?:=|:[ \t]+)|\bdocker (?:pull|run)[ \t]+|^FROM[ \t]+)["']?(?:\$\{\w+:-)?[\w./-]+:(?<version>v?\d+(?:\.\d+)*)/dgm,
  // A namespaced image after docker options, as in docker run --rm example/foo:1.2.3.
  /\bdocker (?:pull|run)[ \t]+-[^\n]*?[ \t]["']?[\w.-]+(?:\/[\w.-]+)+:(?<version>v?\d+(?:\.\d+)*)/dg,
];
const QLTY_PATTERN = /^version = "(?<version>\d[\d.]*)"/dgm;

// Pins no custom manager needs to match. Every entry must still match something.
const EXEMPT = [
  { path: /(^|\/)Dockerfile$/u, line: /^(FROM|ARG) /u, why: "Renovate dockerfile manager" },
  {
    path: /^\.github\/workflows\//u,
    line: /^\s*image: /u,
    why: "Renovate github-actions manager (job containers and services)",
  },
  {
    path: /^\.github\/workflows\//u,
    line: /^\s*cosign-release: /u,
    why: "Renovate github-actions manager (sigstore/cosign-installer)",
  },
  {
    path: /^(scripts\/|\.github\/workflows\/ci-verify\.yml$)/u,
    line: /(curlimages\/curl|amir20\/dozzle|jenkins\/inbound-agent|louislam\/uptime-kuma|louislam\/dockge|henrygd\/beszel-agent|getarcaneapp\/manager|moghtech\/komodo-(?:core|periphery)|woodpeckerci\/woodpecker-cli|codeswhat\/sockguard|\balpine):/u,
    why: "conformance fixtures: the consumer under test or its probe, moved by hand with a suite run",
  },
  {
    path: /^scripts\/tri-tool-conformance\/run-matrix\.sh$/u,
    line: /^\s*(PORTWING|DRYDOCK)_VERSION="/u,
    why: "audited compatibility floor, which must not drift",
  },
  {
    path: /^\.qlty\/qlty\.toml$/u,
    section: /name = "shellcheck"/u,
    why: "held at the version the GitHub runner ships",
  },
  {
    path: /^\.qlty\/qlty\.toml$/u,
    section: /name = "shfmt"/u,
    why: "held to a release that builds on qlty's bundled Go",
  },
  {
    path: /^\.qlty\/qlty\.toml$/u,
    section: /name = "radarlint-iac"/u,
    why: "qlty's own plugin, with no public datasource",
  },
];

const renovate = JSON.parse(read("renovate.json"));
const managers = renovate.customManagers.map((manager) => {
  const files = manager.managerFilePatterns.map((pattern) => new RegExp(pattern.slice(1, -1), "u"));
  return {
    ...manager,
    files,
    paths: tracked.filter((path) => files.some((file) => file.test(path))),
  };
});

function extract(manager, source) {
  return manager.matchStrings.flatMap((pattern) =>
    [...source.matchAll(new RegExp(pattern, "dg"))].map((match) => ({
      pattern,
      value: match.groups.currentValue,
      digest: match.groups.currentDigest,
      digestPinned: /^@sha256:/u.test(source.slice(match.indices.groups.currentValue[1])),
      span: match.indices.groups.currentValue,
    })),
  );
}

function findPins(path, source) {
  const patterns = path === ".qlty/qlty.toml" ? [...PIN_PATTERNS, QLTY_PATTERN] : PIN_PATTERNS;
  return patterns.flatMap((pattern) =>
    [...source.matchAll(pattern)].map((match) => {
      const [start] = match.indices.groups.version;
      const lineEnd = source.indexOf("\n", start);
      return {
        path,
        start,
        version: match.groups.version,
        line: source.slice(source.lastIndexOf("\n", start) + 1, lineEnd < 0 ? undefined : lineEnd),
        section: source.slice(source.lastIndexOf("[[", start), start),
      };
    }),
  );
}

const isManaged = (pin) =>
  managers
    .filter((manager) => manager.paths.includes(pin.path))
    .some((manager) =>
      extract(manager, read(pin.path)).some(
        ({ span }) => pin.start >= span[0] && pin.start < span[1],
      ),
    );
const exemption = (pin) =>
  EXEMPT.find(
    (entry) =>
      entry.path.test(pin.path) && (entry.line?.test(pin.line) ?? entry.section.test(pin.section)),
  );

const pins = scanned.flatMap((path) => findPins(path, read(path)));

test("every pinned tool version is tracked by Renovate or listed as exempt", () => {
  const untracked = pins
    .filter((pin) => !exemption(pin) && !isManaged(pin))
    .map((pin) => `${pin.path}: ${pin.line.trim()}`);

  assert.deepEqual(untracked, [], "add a customManagers entry to renovate.json");
});

test("a new version pin with no manager is reported", () => {
  for (const fixture of [
    "  FOO_VERSION: v1.2.3",
    'FOO_VERSION="1.2.3"',
    "          foo-version: v1.2.3",
    "go run example.com/foo/cmd/foo@v1.2.3",
    "FOO_IMAGE=example/foo:1.2.3",
    "foo=registry.example/team/foo:v1.2.3",
    "docker run example/foo:1.2.3",
    "docker run --rm example/foo:1.2.3",
    "docker run --rm -v /a:/b:ro -p 127.0.0.1:8080:80 --user 1:1 example/foo:1.2.3",
    "docker pull --quiet example/foo:1.2.3",
  ]) {
    const found = findPins(".github/workflows/ci-verify.yml", fixture);

    assert.equal(new Set(found.map((pin) => pin.start)).size, 1, fixture);
    assert.equal(exemption(found[0]), undefined, fixture);
    assert.equal(
      managers.some((manager) => extract(manager, fixture).length > 0),
      false,
      fixture,
    );
  }
});

test("docker option values are not read as pins", () => {
  const fixture =
    "docker run --rm -v /a:/b:ro -p 127.0.0.1:8080:80 --user 1:1 --platform linux/amd64 app";
  assert.deepEqual(findPins(".github/workflows/ci-verify.yml", fixture), []);
});

test("every exemption still covers a real pin", () => {
  const used = new Set(pins.map(exemption));

  assert.deepEqual(
    EXEMPT.filter((entry) => !used.has(entry)).map((entry) => entry.why),
    [],
  );
});

test("every custom manager extracts one exact version from its real files", () => {
  const versions = new Map();
  for (const manager of managers) {
    const matched = new Set();
    assert.equal(
      manager.paths.length,
      manager.files.length,
      `${manager.depNameTemplate}: every managerFilePatterns entry must name a tracked file`,
    );
    for (const path of manager.paths) {
      const found = extract(manager, read(path));
      assert.ok(found.length > 0, `${manager.depNameTemplate}: nothing extracted from ${path}`);
      for (const { pattern, value, digest, digestPinned } of found) {
        matched.add(pattern);
        assert.match(value, /^v?\d+\.\d+(\.\d+)?$/u, `${path}: ${value}`);
        assert.equal(
          Boolean(digest),
          digestPinned,
          `${manager.depNameTemplate}: the digest pinned in ${path} must be captured`,
        );
        const seen = versions.get(manager.depNameTemplate) ?? new Set();
        versions.set(manager.depNameTemplate, seen.add(digest ? `${value}@${digest}` : value));
      }
    }
    assert.deepEqual(
      manager.matchStrings.filter((pattern) => !matched.has(pattern)),
      [],
      `${manager.depNameTemplate}: matchStrings that extract nothing`,
    );
  }
  for (const [dependency, seen] of versions) {
    assert.equal(seen.size, 1, `${dependency} is pinned at different versions: ${[...seen]}`);
  }
});
