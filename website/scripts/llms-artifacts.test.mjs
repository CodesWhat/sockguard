import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  BASE_URL,
  docsDir,
  indexFile,
  mdxToMarkdown,
  readPages,
  readSchemas,
  renderIndex,
  writeArtifacts,
} from "./llms-artifacts.mjs";

const slugs = JSON.parse(readFileSync(join(docsDir, "meta.json"), "utf8")).pages;
const pages = readPages();

// Fenced blocks. A quoted opener (a Callout) sheds its own prefix from each line;
// an unquoted fence keeps every character, a literal "> " included.
function fences(text) {
  const found = [];
  let open = null;
  for (const raw of text.split("\n")) {
    const prefix = open ? open.prefix : /^(?:> )*/.exec(raw)[0];
    const line = raw.startsWith(prefix) ? raw.slice(prefix.length) : raw;
    const marker = /^[ \t]*(`{3,}|~{3,})(.*)$/.exec(line);
    if (open) {
      open.lines.push(line);
      if (marker?.[1].startsWith(open.marker) && !marker[2].trim()) {
        found.push(open.lines.join("\n"));
        open = null;
      }
    } else if (marker) {
      open = { marker: marker[1], prefix, lines: [line] };
    }
  }
  return found;
}

const prose = (text) => {
  const flat = text.replace(/^> ?/gm, "");
  return fences(flat)
    .reduce((rest, block) => rest.replace(block, ""), flat)
    .replace(/(`+)(?:(?!\n\n)[\s\S])*?\1/g, "");
};

const SITE_HOSTS = new Set(["getsockguard.com", "www.getsockguard.com"]);

// Every link to the docs, parsed so the host is compared whole.
const docsLinks = (text) =>
  (text.match(/https?:\/\/[^\s()<>"'`\]]+/g) ?? [])
    .map((found) => new URL(found.replace(/[.,;:]+$/, "")))
    .filter((url) => SITE_HOSTS.has(url.hostname) && /^\/docs(\/|$)/.test(url.pathname));

const htmlDocsLinks = (text) => docsLinks(text).filter((url) => !url.pathname.endsWith(".md"));

// github-slugger's rules, which the docs site uses for heading anchors.
function anchors(body) {
  const found = new Set();
  const flat = fences(body).reduce(
    (rest, block) => rest.replace(block, ""),
    body.replace(/^> ?/gm, ""),
  );
  for (const [, heading] of flat.matchAll(/^#{1,6} +(.+?)(?: +#+)? *$/gm)) {
    const slug = heading
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
      .replace(/`|\*\*/g, "")
      .toLowerCase()
      .replace(/[^\p{L}\p{M}\p{N}\p{Pc} -]/gu, "")
      .replace(/ /g, "-");
    let anchor = slug;
    for (let n = 1; found.has(anchor); n++) anchor = `${slug}-${n}`;
    found.add(anchor);
  }
  return found;
}

test("every page in meta.json gets a Markdown copy and a place in llms-full.txt", () => {
  const out = mkdtempSync(join(tmpdir(), "llms-"));
  try {
    writeArtifacts(out, pages);
    const full = readFileSync(join(out, "llms-full.txt"), "utf8");
    let previous = -1;
    for (const { slug, title, description } of pages) {
      const markdown = readFileSync(join(out, "docs", `${slug}.md`), "utf8");
      assert.ok(markdown.startsWith(`# ${title}\n\n${description}\n\n`), slug);
      const url = slug === "index" ? `${BASE_URL}/docs` : `${BASE_URL}/docs/${slug}`;
      const at = full.indexOf(`\nSource: ${url}\n`);
      assert.ok(at > previous, `${slug} is missing from llms-full.txt or out of order`);
      previous = at;
    }
    assert.deepEqual(
      pages.map((page) => page.slug),
      slugs,
    );
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("llms.txt lists every page and schema, and is up to date", () => {
  const index = readFileSync(indexFile, "utf8");
  for (const slug of slugs) {
    assert.ok(index.includes(`](${BASE_URL}/docs/${slug}.md): `), slug);
  }
  assert.ok(index.includes(`${BASE_URL}/llms-full.txt`));
  assert.equal(
    renderIndex(index, pages, readSchemas()),
    index,
    "run: node scripts/llms-artifacts.mjs --write",
  );
});

test("no frontmatter, JSX or relative links are left outside code", () => {
  for (const { slug, body } of pages) {
    const text = prose(body);
    assert.doesNotMatch(body, /^---\ntitle:/, slug);
    assert.doesNotMatch(text, /(?<!\\)<\/?[A-Za-z!][^\n:]*>/, slug);
    assert.doesNotMatch(text, /\{\/\*|\[#[\w-]+\]\s*$/m, slug);
    assert.doesNotMatch(text, /\]\((?![a-z][a-z0-9+.-]*:)/i, slug);
  }
});

test("fenced code is identical to the source", () => {
  for (const { slug, body } of pages) {
    const source = readFileSync(join(docsDir, `${slug}.mdx`), "utf8");
    assert.deepEqual(fences(body), fences(source), slug);
  }
});

test("links, anchors, callouts and comments are converted", () => {
  const source = [
    'import { Callout } from "fumadocs-ui/components/callout";',
    "",
    "## Title",
    "{/* hidden */}",
    "[a](/admin#x) [b](./presets) [c](#here) [d](/docs/podman) [e](https://example.com/)",
    "`[f](/kept) <Kept>`",
    "",
    '<Callout type="warn" title="Careful">',
    "  Body [g](/security).",
    "",
    "  ```sh",
    "  cat <file> {x}",
    "  ```",
    "</Callout>",
  ].join("\n");

  assert.equal(
    mdxToMarkdown(source, "swarm"),
    [
      "## Title",
      "",
      `[a](${BASE_URL}/docs/admin.md#x) [b](${BASE_URL}/docs/presets.md) [c](${BASE_URL}/docs/swarm.md#here) [d](${BASE_URL}/docs/podman.md) [e](https://example.com/)`,
      "`[f](/kept) <Kept>`",
      "",
      "> **Warning: Careful**",
      ">",
      "> Body [g](https://www.getsockguard.com/docs/security.md).",
      ">",
      ">   ```sh",
      ">   cat <file> {x}",
      ">   ```",
    ].join("\n"),
  );
});

test("an unknown component or expression fails the build", () => {
  for (const source of ["<Tabs>\nx\n</Tabs>", "Hi <Badge />", "<>x</>", "Total: {count}"]) {
    assert.throws(() => mdxToMarkdown(source, "index"), /unsupported JSX or expression/, source);
  }
});

test("every form of link to a docs page goes to its Markdown copy", () => {
  const md = `${BASE_URL}/docs`;
  for (const [target, expected] of [
    ["/security", `${md}/security.md`],
    ["/security#x", `${md}/security.md#x`],
    ["/security/", `${md}/security.md`],
    ["/security/?a=1#x", `${md}/security.md?a=1#x`],
    ["/security?a=1", `${md}/security.md?a=1`],
    ["/", `${md}/index.md`],
    ["/#x", `${md}/index.md#x`],
    ["/docs", `${md}/index.md`],
    ["/docs/security", `${md}/security.md`],
    ["./security#x", `${md}/security.md#x`],
    ["security", `${md}/security.md`],
    ["#x", `${md}/swarm.md#x`],
    [`${md}`, `${md}/index.md`],
    [`${md}/security#x`, `${md}/security.md#x`],
    ["https://getsockguard.com/docs/security/", `${md}/security.md`],
  ]) {
    assert.equal(mdxToMarkdown(`[a](${target})`, "swarm"), `[a](${expected})`, target);
  }
});

test("links to anything else keep their address", () => {
  for (const target of [
    "https://getsockguard.com/schema/verify.schema.json",
    "https://www.getsockguard.com/compare",
    "https://www.getsockguard.com/",
    "https://example.com/docs/security",
  ]) {
    assert.equal(mdxToMarkdown(`[a](${target})`, "index"), `[a](${target})`, target);
  }
  assert.equal(
    mdxToMarkdown("[a](/sockguard-logo.png)", "index"),
    `[a](${BASE_URL}/docs/sockguard-logo.png)`,
  );
});

test("a site-relative link to a missing docs page fails the build", () => {
  for (const target of ["/nope", "./nope#x", "/docs/nope"]) {
    assert.throws(() => mdxToMarkdown(`[a](${target})`, "index"), /doesn't exist/, target);
  }
});

test("no generated copy links to an HTML docs page", () => {
  assert.equal(htmlDocsLinks(`[a](${BASE_URL}/docs/security#x)`).length, 1);
  for (const { slug, body } of pages) {
    assert.deepEqual(htmlDocsLinks(prose(body)).map(String), [], slug);
  }
});

test("a fence closes only at its own indent and quote depth", () => {
  for (const inner of ["    ```", "> ```", "\t```"]) {
    const source = ["```md", inner, "<Kept> [a](/nope)", "```"].join("\n");
    assert.equal(mdxToMarkdown(source, "index"), source, inner);
  }
  const listed = ["1. Run:", "", "     ```sh", "     <x>", "     ```"].join("\n");
  assert.equal(mdxToMarkdown(listed, "index"), listed);
  assert.throws(() => mdxToMarkdown("> ```\n> a\n\n```", "index"), /unclosed code fence/);
});

test("an absolute link to a missing docs page fails the build", () => {
  for (const target of [`${BASE_URL}/docs/nope`, "https://getsockguard.com/docs/nope.md#x"]) {
    assert.throws(() => mdxToMarkdown(`[a](${target})`, "index"), /doesn't exist/, target);
  }
  for (const target of [`${BASE_URL}/docs/security.md#x`, `${BASE_URL}/docs/sockguard-logo.png`]) {
    assert.equal(mdxToMarkdown(`[a](${target})`, "index"), `[a](${target})`, target);
  }
});

test("Callout attributes are read in either quote style, and nothing else", () => {
  assert.equal(
    mdxToMarkdown("<Callout type='warn' title='Say \"no\"'>\nx\n</Callout>", "index"),
    '> **Warning: Say "no"**\n>\n> x',
  );
  for (const attributes of ['type={"warn"}', "title={name}", "type=warn", "title"]) {
    assert.throws(
      () => mdxToMarkdown(`<Callout ${attributes}>\nx\n</Callout>`, "index"),
      /unsupported Callout attribute/,
      attributes,
    );
  }
});

test("custom heading ids fail the build and every fragment has its heading", () => {
  for (const heading of ["## Title [#x]", "### Title \\[#x]"]) {
    assert.throws(() => mdxToMarkdown(heading, "index"), /custom heading id/, heading);
  }
  const known = new Map(pages.map((page) => [page.slug, anchors(page.body)]));
  const broken = [];
  for (const { slug, body } of pages) {
    for (const url of docsLinks(prose(body)).filter((link) => link.hash)) {
      const target = url.pathname.slice("/docs/".length, -".md".length);
      if (!known.get(target)?.has(decodeURIComponent(url.hash.slice(1)))) {
        broken.push(`${slug} -> ${target}${url.hash}`);
      }
    }
  }
  assert.deepEqual(broken, []);
});

test("reference-style links fail the build", () => {
  for (const source of ["[s]: /security", "> [s]: /security", "- [s]:\n  /security"]) {
    assert.throws(() => mdxToMarkdown(source, "index"), /reference-style link/, source);
  }
});

test("fence comparison keeps a literal quote marker", () => {
  const fence = "```md\n> quoted\n```";
  assert.notDeepEqual(fences(fence), fences("```md\nquoted\n```"));
  for (const source of [fence, `<Callout>\n${fence}\n</Callout>`]) {
    assert.deepEqual(fences(mdxToMarkdown(source, "index")), [fence]);
  }
});
