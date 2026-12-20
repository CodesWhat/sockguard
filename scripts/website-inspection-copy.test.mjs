import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { SITE_CONFIG as docs } from "../docs/src/lib/site-config.ts";
import { faqItems } from "../website/src/app/data/faq.ts";
import { SITE_CONFIG as site } from "../website/src/lib/site-config.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\s+/gu, " ");
const hero = read("../website/src/components/hero.tsx");
const faq = faqItems.find(({ question }) => question.includes("default-deny"));

for (const [surface, text] of [
  ["homepage", hero.match(/<p className="lede">(.*?)<\/p>/u)?.[1]],
  ["FAQ", faq?.answer],
  ["llms.txt", read("../website/public/llms.txt").split("## Key capabilities")[0]],
  ["site metadata", site.description],
  ["docs metadata", docs.description],
]) {
  test(`${surface} explains when Sockguard inspects request bodies`, () => {
    assert.match(text, /method and path/iu);
    assert.match(
      text,
      /bod(?:y|ies) (?:when a route policy or (?:a )?rule requires it|where route policy or a rule calls for it)|body inspection on supported routes and rules that match body fields/iu,
    );
    assert.doesNotMatch(text, /(?:every|each|all) (?:request )?bod(?:y|ies)\b/iu);
    assert.doesNotMatch(text, /method, path, and (?:request )?body/iu);
  });
}

test("homepage structured data uses the same description as the site", () => {
  const page = read("../website/src/app/page.tsx");
  const software = page.match(/const softwareAppJsonLd = \{(.*?)\};/u)?.[1];
  assert.match(software, /description: SITE_CONFIG\.description,/u);
});
