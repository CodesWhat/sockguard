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

  test(`${surface} passes an output directory to TLS bootstrap`, () => {
    const example = page.match(/^sockguard tls bootstrap .+$/mu)?.[0];
    assert.ok(example, "Expected a TLS bootstrap CLI example");
    assert.match(example, /\s--dir(?:\s+|=)[^\s-]\S*/u);
  });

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

  test(`${surface} tells users to apply workload rules before connecting clients`, () => {
    const policy = paragraphs.find((paragraph) =>
      /\badd \[?rules for your workload/iu.test(paragraph),
    );
    assert.ok(policy, "Expected a reminder to add workload rules");
    assert.match(
      policy,
      /\balready running, restart\b[^.]*\bbefore\b[^.]*\bconnect(?:ing)? clients\b/u,
    );
    assert.match(policy, /\bHot reload is off by default\b/u);
  });
}

test("Getting Started gives restart commands for both Docker installation methods", () => {
  const guide = readFileSync(
    new URL("../docs/content/docs/getting-started.mdx", import.meta.url),
    "utf8",
  );
  const connection = guide.match(/^## Connecting Your Apps\n([\s\S]*?)(?=^## )/mu)?.[1];
  assert.ok(connection, "Expected client connection instructions");
  assert.match(connection, /^- .*`docker compose restart sockguard`/mu);
  assert.match(connection, /^- .*`docker restart sockguard`/mu);
});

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
