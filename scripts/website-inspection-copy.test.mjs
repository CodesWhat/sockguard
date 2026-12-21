import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { SITE_CONFIG as docs } from "../docs/src/lib/site-config.ts";
import { faqItems } from "../website/src/app/data/faq.ts";
import { SITE_CONFIG as site } from "../website/src/lib/site-config.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\s+/gu, " ");
const hero = read("../website/src/components/hero.tsx");
const faq = faqItems.find(({ question }) => question.includes("default-deny"));

const assertScopedCopy = (surface, text, scope) => {
  assert.ok(text.includes(scope), `Expected "${scope}" in ${surface}`);
  const normalized = text.replace(/['’]s\b/giu, "").replace(/\s+/gu, " ");
  assert.doesNotMatch(normalized, /\b(?:every|each|all) (?:\w+ ){0,5}bod(?:y|ies)\b/iu);
  assert.doesNotMatch(
    normalized,
    /\bbod(?:y|ies) of (?:every|each|all) (?:\w+ ){0,3}requests?\b/iu,
  );
  assert.doesNotMatch(
    normalized,
    /\bmethod, path,? (?:and|&) (?:the )?(?:request )?bod(?:y|ies)\b/iu,
  );
};

const metadataScope = "inspects request bodies when a route policy or rule requires it";
for (const [surface, text, scope] of [
  [
    "homepage",
    hero.match(/<p className="lede">(.*?)<\/p>/u)?.[1],
    "checks their bodies where route policy or a rule calls for it",
  ],
  ["FAQ", faq?.answer, "It inspects the request body when a route policy or a rule requires it"],
  [
    "llms.txt",
    read("../website/public/llms.txt").split("## Key capabilities")[0],
    "with body inspection on supported routes and rules that match body fields",
  ],
  ["site metadata", site.description, metadataScope],
  ["docs metadata", docs.description, metadataScope],
  [
    "CLI help",
    read("../app/internal/cmd/root.go").match(/\bLong:\s*`([^`]+)`/u)?.[1],
    metadataScope,
  ],
]) {
  test(`${surface} explains when Sockguard inspects request bodies`, () => {
    assert.match(text, /method and path/iu);
    assertScopedCopy(surface, text, scope);
  });
}

test("README explains when Sockguard inspects request bodies", () => {
  assertScopedCopy("README", read("../README.md"), metadataScope);
});

const validScoped = `Sockguard filters by method and path. It ${metadataScope}.`;

test("scoped fixture passes the copy checks", () => {
  assert.doesNotThrow(() => assertScopedCopy("fixture", validScoped, metadataScope));
});

test("scoped request bodies on all supported routes pass the copy checks", () => {
  const text = `${validScoped} It checks request bodies on all supported routes.`;
  assert.doesNotThrow(() => assertScopedCopy("fixture", text, metadataScope));
});

for (const claim of [
  "It inspects every request's body.",
  "It inspects each request’s body.",
  "It inspects all request bodies.",
  "It filters by method, path and body.",
  "It filters by method, path, and request bodies.",
  "It filters by method, path and request bodies.",
  "It inspects the bodies of all requests.",
  "It inspects the body of every request.",
  "It inspects every single incoming HTTP request body.",
  "It filters by method, path, and the body.",
  "It filters by method, path & body.",
  "It filters by method, path and the request body.",
]) {
  test(`rejects appended claim: ${claim}`, () => {
    assert.throws(() => assertScopedCopy("fixture", `${validScoped} ${claim}`, metadataScope), {
      operator: "doesNotMatch",
    });
  });
}
