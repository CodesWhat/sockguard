import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const surfaces = [
  ["README", "../README.md"],
  ["Getting Started", "../docs/content/docs/getting-started.mdx"],
];

for (const [surface, path] of surfaces) {
  const page = readFileSync(new URL(path, import.meta.url), "utf8");
  const paragraphs = page.split(/\n\s*\n/gu).map((paragraph) => paragraph.replace(/\s+/gu, " "));

  test(`${surface} separates verify preflight from readiness`, () => {
    const preflight = paragraphs.find((paragraph) => paragraph.includes("`sockguard verify`"));
    assert.ok(preflight, "Expected verify guidance");
    assert.match(preflight, /\bpreflight\b/u);
    const skip = paragraphs.find((paragraph) => /\blistener\b[^.]*`skip`/u.test(paragraph));
    assert.ok(skip, "Expected listener skip guidance");
    assert.match(skip, /\bunreachable\b[^.]*\bmutual TLS\b/u);
    assert.match(skip, /\b(?:without failing the command|doesn't change the exit code)\b/u);
    const readiness = paragraphs.find((paragraph) => paragraph.includes("For readiness,"));
    assert.ok(readiness, "Expected readiness guidance");
    assert.match(readiness, /`health\.readiness\.enabled`/u);
    assert.match(readiness, /\bHTTP 200\b[^.]*`\/ready`/u);
  });

  test(`${surface} tells users to add workload rules before connecting clients`, () => {
    assert.ok(
      paragraphs.some((paragraph) =>
        /\badd \[?rules for your workload[^.]* before connecting clients\b/iu.test(paragraph),
      ),
      "Expected a reminder to add workload rules before connecting clients",
    );
  });
}

test("README limits policy suggestions to rule misses and preserves profile placement", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8").replace(
    /\s+/gu,
    " ",
  );
  const guidance = readme.match(
    /`sockguard policy suggest --from <access-log>`(.*?)Use `sockguard verify`/u,
  )?.[1];
  assert.ok(guidance, "Expected policy suggestion guidance");
  assert.match(guidance, /\bOnly would-denies with `reason_code: no_matching_allow_rule`/u);
  assert.match(guidance, /\bskips explicit deny and hold rules\b/u);
  assert.match(guidance, /\bnamed profile\b[^.]*`clients\.profiles`/u);
  assert.match(guidance, /\broot policy\b[^.]*\btop-level `rules:`/u);
});
