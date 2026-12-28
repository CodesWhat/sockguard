import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const exists = (path) => existsSync(new URL(`../${path}`, import.meta.url));
const insights = read("security-insights.yml");

describe("security-insights.yml", () => {
  it("links only to repository files that exist", () => {
    const paths = [...insights.matchAll(/CodesWhat\/sockguard\/(?:blob\/)?main\/(\S+)/g)];
    assert.ok(paths.length > 5);
    for (const [, path] of paths) assert.ok(exists(path), path);
  });

  it("links only to docs pages that exist", () => {
    const docs = "https://getsockguard.com/docs/";
    const pages = insights.split(/[\s"']+/).filter((word) => word.startsWith(docs));
    assert.ok(pages.length > 3);
    for (const page of pages.map((url) => url.slice(docs.length)))
      assert.ok(exists(`docs/content/docs/${page}.mdx`), page);
  });

  it("gives the security contact that SECURITY.md gives", () => {
    const email = insights.match(/email: (\S+)/)[1];
    const policy = read("SECURITY.md").match(/private vulnerability reporting\][^<]+<([^>]+)>/)[1];
    assert.equal(email, policy);
  });

  it("lists every registry the release publishes to", () => {
    const workflow = read(".github/workflows/release-from-tag.yml").replaceAll(
      "$" + "{{ github.repository }}",
      "codeswhat/sockguard",
    );
    const images = workflow.matchAll(/^\s+((?:ghcr|docker|quay)\.io\/codeswhat\/sockguard)$/gm);
    const names = new Set([...images].map(([, name]) => name));
    assert.equal(names.size, 3);
    for (const name of names) assert.ok(insights.includes(`repository_url=${name}\n`), name);
  });
});
