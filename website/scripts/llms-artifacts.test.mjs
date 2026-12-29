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

// Fenced blocks with any blockquote prefix removed.
function fences(text) {
  const found = [];
  let open = null;
  for (const raw of text.split("\n")) {
    const line = raw.replace(/^> ?/, "");
    const marker = /^[ \t]*(`{3,}|~{3,})(.*)$/.exec(line);
    if (open) {
      open.lines.push(line);
      if (marker?.[1].startsWith(open.marker) && !marker[2].trim()) {
        found.push(open.lines.join("\n"));
        open = null;
      }
    } else if (marker) {
      open = { marker: marker[1], lines: [line] };
    }
  }
  return found;
}

const prose = (text) =>
  fences(text)
    .reduce((rest, block) => rest.replace(block, ""), text.replace(/^> ?/gm, ""))
    .replace(/(`+)(?:(?!\n\n)[\s\S])*?\1/g, "");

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
    "## Title [#custom-id]",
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
  const html = /https?:\/\/(?:www\.)?getsockguard\.com\/docs(?![\w-]|\/[\w-]+\.md)/;
  for (const { slug, body } of pages) {
    assert.doesNotMatch(prose(body), html, slug);
  }
});
