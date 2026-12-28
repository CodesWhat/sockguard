import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";

const repoRoot = resolve(import.meta.dirname, "..");
const configsDir = resolve(repoRoot, "app/configs");
const presetsDocPath = resolve(repoRoot, "docs/content/docs/presets.mdx");

// Shipped in /etc/sockguard/ but not workload presets: the default config the
// image loads, the listeners example and the audit-mode discovery aid.
const nonWorkloadConfigs = new Set(["sockguard", "multi-listener", "discovery"]);

const shippedConfigs = readdirSync(configsDir)
  .filter((name) => name.endsWith(".yaml"))
  .map((name) => name.replace(/\.yaml$/u, ""))
  .sort();
const workloadPresets = shippedConfigs.filter((name) => !nonWorkloadConfigs.has(name));

const docsSource = readFileSync(presetsDocPath, "utf8");
const documentedPresets = [...docsSource.matchAll(/^## .*\(`([a-z0-9-]+)\.yaml`\)\s*$/gmu)]
  .map((match) => match[1])
  .sort();

test("every non-workload config named here still ships", () => {
  for (const name of nonWorkloadConfigs) {
    assert.ok(shippedConfigs.includes(name), `${name}.yaml is not in app/configs`);
  }
});

test("docs presets page has a section for every shipped workload preset", () => {
  const missing = workloadPresets.filter((name) => !documentedPresets.includes(name));
  const extra = documentedPresets.filter((name) => !workloadPresets.includes(name));
  assert.deepEqual(
    { missing, extra },
    { missing: [], extra: [] },
    `presets.mdx is out of step with app/configs. Missing from docs: ${missing.join(", ") || "none"}. Not shipped: ${extra.join(", ") || "none"}.`,
  );
  assert.equal(
    new Set(documentedPresets).size,
    documentedPresets.length,
    "duplicate preset section",
  );
});

test("docs conformance table only names shipped presets", () => {
  const tableNames = [...docsSource.matchAll(/^\| ((?:`[a-z0-9-]+`(?:, )?)+) \|/gmu)].flatMap(
    (match) => [...match[1].matchAll(/`([a-z0-9-]+)`/gu)].map((m) => m[1]),
  );
  const unknown = tableNames.filter((name) => !shippedConfigs.includes(name));
  assert.deepEqual(unknown, [], `conformance table names unshipped presets: ${unknown.join(", ")}`);
  const untracked = workloadPresets.filter((name) => !tableNames.includes(name));
  assert.deepEqual(untracked, [], `conformance table is missing presets: ${untracked.join(", ")}`);
});

test("preset counts in docs, README and site copy match the directory", () => {
  const docsFileCount = docsSource.match(/Three of the (\d+)\s+files there/u);
  assert.ok(docsFileCount, "presets.mdx no longer says how many files ship in /etc/sockguard/");
  assert.equal(Number(docsFileCount[1]), shippedConfigs.length, "presets.mdx file count");

  const readme = readFileSync(resolve(repoRoot, "README.md"), "utf8");
  const readmeCount = readme.match(/### Bundled presets \((\d+)\)/u);
  assert.ok(readmeCount, "README bundled presets heading not found");
  assert.equal(Number(readmeCount[1]), workloadPresets.length, "README preset count");

  const summary = readFileSync(resolve(repoRoot, "website/public/llms.txt"), "utf8");
  const summaryCount = summary.match(/Bundled presets: (\d+) ready-made/u);
  assert.ok(summaryCount, "llms.txt bundled presets count not found");
  assert.equal(Number(summaryCount[1]), workloadPresets.length, "llms.txt preset count");

  const features = readFileSync(resolve(repoRoot, "website/src/app/data/features.ts"), "utf8");
  const featureCount = features.match(/(\d+) bundled workload presets/u);
  assert.ok(featureCount, "features.ts bundled workload presets count not found");
  assert.equal(Number(featureCount[1]), workloadPresets.length, "features.ts preset count");
});
