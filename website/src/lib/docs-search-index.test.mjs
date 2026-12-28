import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { buildIndex, outFile, render } from "../../scripts/docs-search-index.mjs";

test("docs search index is in sync with docs/content", () => {
  assert.equal(
    readFileSync(outFile, "utf8"),
    render(buildIndex()),
    "run: node scripts/docs-search-index.mjs",
  );
});

test("docs search index covers pages and headings", () => {
  const { pages, items } = buildIndex();
  assert.equal(pages[0][1], "/docs");
  assert.ok(pages.some(([, url]) => url === "/docs/getting-started"));
  assert.ok(
    items.some(
      ([, heading, anchor]) =>
        heading === "Docker Compose (recommended)" && anchor === "docker-compose-recommended",
    ),
  );
  assert.ok(
    items.some(
      ([page, heading, anchor]) =>
        pages[page]?.[1] === "/docs/request-body-policy" &&
        heading === "Resource ceilings" &&
        anchor === "resource-ceilings",
    ),
  );
  assert.ok(items.every(([page]) => page >= 0 && page < pages.length));
});

test("configuration bookmarks point to unique, indexed guide sections", () => {
  const { pages, items } = buildIndex();
  const sections = new Set(items.map(([page, , anchor]) => `${pages[page][1]}#${anchor}`));
  const config = readFileSync(
    new URL("../../../docs/content/docs/configuration.mdx", import.meta.url),
    "utf8",
  );
  const ids = new Set();
  for (const [, id, href] of config.matchAll(
    /<a data-config-guide="" id="([^"]+)" href="([^"]+)"/gu,
  )) {
    assert.ok(!ids.has(id), `duplicate bookmark: ${id}`);
    assert.ok(!sections.has(`/docs/configuration#${id}`), `bookmark shadows a heading: ${id}`);
    assert.ok(sections.has(href), `missing destination: ${href}`);
    ids.add(id);
  }
  assert.ok(
    ids.has("libpod_container_create-1"),
    "the second Podman heading needs its original bookmark",
  );
});
