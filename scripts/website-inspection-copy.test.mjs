import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { SITE_CONFIG as docs } from "../docs/src/lib/site-config.ts";
import { faqItems } from "../website/src/app/data/faq.ts";
import { SITE_CONFIG as site } from "../website/src/lib/site-config.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\s+/gu, " ");
const hero = read("../website/src/components/hero.tsx");
const faq = faqItems.find(({ question }) => question.includes("default-deny"));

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
]) {
  test(`${surface} explains when Sockguard inspects request bodies`, () => {
    assert.match(text, /method and path/iu);
    assert.ok(text.includes(scope), `Expected "${scope}" in ${surface}`);
    assert.doesNotMatch(text, /\b(?:every|each|all)\s+(?:\w+\s+){0,3}bod(?:y|ies)\b/iu);
    assert.doesNotMatch(text, /method, path, and (?:request )?body/iu);
  });
}
