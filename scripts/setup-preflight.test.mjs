import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const surfaces = [
  ["README", "../README.md"],
  ["Getting Started", "../docs/content/docs/getting-started.mdx"],
];

function assertTLSBootstrapDirectories(page) {
  const examples = page.match(/^[ \t]*sockguard tls bootstrap(?:[ \t][^\r\n]*)?$/gmu) ?? [];
  assert.ok(examples.length > 0, "Expected a TLS bootstrap CLI example");

  for (const example of examples) {
    const flags = [...example.matchAll(/[ \t]--dir(?=[ \t=]|$)/gu)];
    assert.equal(flags.length, 1, `Expected one --dir flag in ${example}`);
    const [flag] = flags;
    const args = example.slice(flag.index + flag[0].length);
    const match = args.match(/^(?:[ \t]+|=)(?:"([^"]*)"|'([^']*)'|([^\s"'=]+))(?=[ \t]|$)/u);
    const directory = (match?.[1] ?? match?.[2] ?? match?.[3])?.trim();
    assert.ok(
      directory && !directory.startsWith("-"),
      `Expected a directory after --dir in ${example}`,
    );
  }
}

for (const [surface, path] of surfaces) {
  const page = readFileSync(new URL(path, import.meta.url), "utf8");
  const paragraphs = page.split(/\n\s*\n/gu).map((paragraph) => paragraph.replace(/\s+/gu, " "));

  test(`${surface} passes an output directory to TLS bootstrap`, () => {
    assertTLSBootstrapDirectories(page);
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

test("checks later TLS bootstrap examples for missing and empty directories", () => {
  const valid = 'sockguard tls bootstrap --dir="/etc/sockguard/tls" --server-name HOST';
  const invalid = [
    "--server-name HOST",
    "--dir",
    "--dir --server-name HOST",
    "--dir=--server-name",
    "--dir=",
    '--dir ""',
    "--dir=''",
    '--dir " "',
    '--dir /etc/sockguard/tls --dir=""',
  ];

  assert.doesNotThrow(() => assertTLSBootstrapDirectories(valid));
  for (const args of invalid) {
    assert.throws(
      () => assertTLSBootstrapDirectories(`${valid}\nsockguard tls bootstrap ${args}`),
      { name: "AssertionError" },
    );
  }
});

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
