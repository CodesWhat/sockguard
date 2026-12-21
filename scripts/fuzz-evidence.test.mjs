import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const manifestPath = ".github/ci-fuzzers-nightly.json";
const manifestUrl = `https://github.com/CodesWhat/sockguard/blob/main/${manifestPath}`;

for (const page of ["README.md", "docs/content/docs/security.mdx"]) {
  test(`${page} links to the nightly fuzzing manifest instead of a fixed count`, () => {
    const text = readFileSync(new URL(`../${page}`, import.meta.url), "utf8");
    assert.ok(text.includes(manifestUrl));
    assert.doesNotMatch(text, /\b\d+ fuzz targets\b/u);
  });
}
