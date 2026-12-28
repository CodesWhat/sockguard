import assert from "node:assert/strict";
import { test } from "node:test";

import {
  canonicalizePathname,
  createBeforeSend,
  getAnalyticsConfig,
  getSurface,
  isAllowedCta,
  POSTHOG_API_HOST,
  POSTHOG_UI_HOST,
  PRODUCTION_ORIGIN,
  toPublicDocsPathname,
} from "../website/src/lib/analytics-contract.ts";

const ROUTES = new Set(["/", "/compare", "/docs", "/docs/security"]);
// posthog-js attaches these to every envelope by default. PostHog's
// cookieless server-hash ingestion reads them straight off event.properties
// and drops the event with a cookieless_missing_user_agent /
// cookieless_missing_host warning if either is absent, so before_send must
// require and forward them.
const COOKIELESS_HASH_PROPERTIES = {
  $raw_user_agent: "Mozilla/5.0 (Test Runner)",
  $host: "getsockguard.com",
};

test("analytics requires the complete exact public environment contract", () => {
  assert.deepEqual(
    getAnalyticsConfig({
      NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN: "phc_public-token_123",
      NEXT_PUBLIC_POSTHOG_HOST: POSTHOG_API_HOST,
      NEXT_PUBLIC_POSTHOG_UI_HOST: POSTHOG_UI_HOST,
    }),
    {
      token: "phc_public-token_123",
      apiHost: POSTHOG_API_HOST,
      uiHost: POSTHOG_UI_HOST,
    },
  );

  for (const env of [
    {},
    { NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN: "phc_public-token_123" },
    {
      NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN: "public-token",
      NEXT_PUBLIC_POSTHOG_HOST: POSTHOG_API_HOST,
      NEXT_PUBLIC_POSTHOG_UI_HOST: POSTHOG_UI_HOST,
    },
    {
      NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN: "phc_public-token_123",
      NEXT_PUBLIC_POSTHOG_HOST: "https://us.i.posthog.com",
      NEXT_PUBLIC_POSTHOG_UI_HOST: POSTHOG_UI_HOST,
    },
    {
      NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN: "phc_public-token_123",
      NEXT_PUBLIC_POSTHOG_HOST: POSTHOG_API_HOST,
      NEXT_PUBLIC_POSTHOG_UI_HOST: "https://eu.posthog.com",
    },
  ]) {
    assert.equal(getAnalyticsConfig(env), null);
  }
});

test("canonical paths never retain hostile URL data or unknown path text", () => {
  assert.equal(canonicalizePathname("/", ROUTES), "/");
  assert.equal(canonicalizePathname("/compare/", ROUTES), "/compare");
  assert.equal(canonicalizePathname("/compare/?utm_source=secret#secret", ROUTES), "/compare");
  assert.equal(canonicalizePathname("/private/decoded-secret", ROUTES), "/_other");
  assert.equal(canonicalizePathname("/%64ocs", ROUTES), "/_other");
  assert.equal(canonicalizePathname("https://evil.example/compare", ROUTES), "/_other");
  assert.equal(canonicalizePathname(undefined, ROUTES), "/_other");

  assert.equal(getSurface("/docs"), "docs");
  assert.equal(getSurface("/docs/security"), "docs");
  assert.equal(getSurface("/docs-secret"), "marketing");
  assert.equal(getSurface("/"), "marketing");
});

test("docs pathnames restore the public base path stripped by Next", () => {
  assert.equal(toPublicDocsPathname("/"), "/docs");
  assert.equal(toPublicDocsPathname("/security"), "/docs/security");
  assert.equal(toPublicDocsPathname("/docs"), "/docs");
  assert.equal(toPublicDocsPathname("/docs/security"), "/docs/security");
  assert.equal(toPublicDocsPathname(undefined), undefined);
});

test("CTA tuples exactly cover the approved marketing and docs surfaces", () => {
  const expected = new Set([
    "marketing\0docs_root\0header",
    "marketing\0github_repository\0header",
    "marketing\0docs_root\0hero",
    "marketing\0github_repository\0hero",
    "marketing\0docs_root\0comparison",
    "marketing\0github_repository\0comparison",
    "marketing\0install_tab\0get_started",
    "marketing\0install_quick\0get_started",
    "marketing\0install_secure\0get_started",
    "marketing\0docs_root\0get_started",
    "marketing\0docs_root\0footer",
    "marketing\0github_repository\0footer",
    "marketing\0community_discord\0footer",
    "marketing\0github_repository\0star_history",
    "docs\0docs_root\0header",
    "docs\0github_repository\0header",
    "docs\0docs_root\0footer",
    "docs\0github_repository\0footer",
  ]);
  const surfaces = ["marketing", "docs"];
  const ids = [
    "docs_root",
    "github_repository",
    "community_discord",
    "install_tab",
    "install_quick",
    "install_secure",
  ];
  const placements = ["header", "hero", "comparison", "get_started", "footer", "star_history"];
  const actual = new Set();

  for (const surface of surfaces) {
    for (const id of ids) {
      for (const placement of placements) {
        if (isAllowedCta(surface, id, placement)) {
          actual.add(`${surface}\0${id}\0${placement}`);
        }
      }
    }
  }

  assert.deepEqual(actual, expected);
  assert.equal(isAllowedCta("docs", "github_repository", "hero"), false);
  assert.equal(isAllowedCta("marketing", "live_demo", "hero"), false);
  assert.equal(isAllowedCta("marketing", "github_repository", "unknown"), false);
});

test("person-property envelopes never reach the wire", () => {
  // With save_referrer enabled, posthog-js builds a TOP-LEVEL $set_once
  // sibling of properties via get_initial_props(), and it carries
  // $initial_referrer: the full referrer URL, path and query included. Today
  // person_profiles: "never" also stops posthog-js populating it, but that is
  // a second, independent guard — this asserts the sanitizer strips the
  // envelope on its own, so neither guard can be removed silently.
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const result = beforeSend({
    uuid: "018f0000-0000-7000-8000-000000000009",
    event: "$pageview",
    $set: { email: "someone@example.com" },
    $set_once: {
      $initial_referrer: "https://mail.example.com/inbox/private-thread?id=42",
      $initial_referring_domain: "mail.example.com",
      $initial_utm_source: "hn",
    },
    properties: {
      ...COOKIELESS_HASH_PROPERTIES,
      path: "/",
      $referrer: "https://mail.example.com/inbox/private-thread?id=42",
      $referring_domain: "mail.example.com",
    },
  });

  assert.equal(Object.hasOwn(result, "$set_once"), false);
  assert.equal(Object.hasOwn(result, "$set"), false);
  assert.equal(result.properties.$initial_referrer, undefined);
  assert.equal(result.properties.$referrer, undefined);
  // The hostname is still forwarded — this test must not pass by the
  // sanitizer having dropped acquisition data wholesale.
  assert.equal(result.properties.$referring_domain, "mail.example.com");
  assert.equal(
    JSON.stringify(result).includes("private-thread"),
    false,
    "no part of the envelope may carry the referrer path",
  );
});

test("pageviews are rebuilt from the canonical production URL and a minimal envelope", () => {
  const timestamp = new Date("2026-08-14T12:00:00.000Z");
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const result = beforeSend({
    uuid: "018f0000-0000-7000-8000-000000000001",
    event: "$pageview",
    timestamp,
    $set: { email: "secret@example.com" },
    properties: {
      ...COOKIELESS_HASH_PROPERTIES,
      token: "attacker-token",
      distinct_id: "$posthog_cookieless",
      $cookieless_mode: true,
      $process_person_profile: false,
      path: "/compare/?utm_source=secret#secret",
      surface: "docs",
      title: "Private title",
      $referrer: "https://secret.example",
      $set: { plan: "secret" },
    },
  });

  assert.deepEqual(result, {
    uuid: "018f0000-0000-7000-8000-000000000001",
    event: "$pageview",
    timestamp,
    properties: {
      token: "phc_public-token_123",
      distinct_id: "$posthog_cookieless",
      $cookieless_mode: true,
      $process_person_profile: false,
      schema_version: 1,
      site: "sockguard",
      surface: "marketing",
      path: "/compare",
      $current_url: `${PRODUCTION_ORIGIN}/compare`,
      $pathname: "/compare",
      ...COOKIELESS_HASH_PROPERTIES,
    },
  });
});

test("pageleave events are rebuilt from the canonical production URL just like pageviews", () => {
  const timestamp = new Date("2026-08-14T12:00:05.000Z");
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const result = beforeSend({
    uuid: "018f0000-0000-7000-8000-000000000009",
    event: "$pageleave",
    timestamp,
    properties: {
      ...COOKIELESS_HASH_PROPERTIES,
      token: "attacker-token",
      // posthog-js emits $pageleave itself, carrying $current_url rather
      // than a hand-supplied path.
      $current_url: `${PRODUCTION_ORIGIN}/compare/?utm_source=secret#secret`,
      title: "Private title",
    },
  });

  assert.deepEqual(result, {
    uuid: "018f0000-0000-7000-8000-000000000009",
    event: "$pageleave",
    timestamp,
    properties: {
      token: "phc_public-token_123",
      schema_version: 1,
      site: "sockguard",
      surface: "marketing",
      path: "/compare",
      $current_url: `${PRODUCTION_ORIGIN}/compare`,
      $pathname: "/compare",
      ...COOKIELESS_HASH_PROPERTIES,
    },
  });
  assert.equal(result.properties.$pathname, result.properties.path);
  assert.equal(new URL(result.properties.$current_url).pathname, result.properties.$pathname);
});

test("$pathname mirrors the canonical path for both pageviews and pageleaves, even when it collapses to /_other", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);

  for (const event of ["$pageview", "$pageleave"]) {
    const known = beforeSend({
      uuid: "018f0000-0000-7000-8000-00000000000a",
      event,
      properties: { ...COOKIELESS_HASH_PROPERTIES, path: "/docs/security" },
    });
    assert.equal(known.properties.$pathname, "/docs/security");
    assert.equal(known.properties.$pathname, known.properties.path);

    const unlisted = beforeSend({
      uuid: "018f0000-0000-7000-8000-00000000000b",
      event,
      properties: { ...COOKIELESS_HASH_PROPERTIES, path: "/private/unlisted" },
    });
    assert.equal(unlisted.properties.$pathname, "/_other");
    assert.equal(unlisted.properties.$pathname, unlisted.properties.path);
  }
});

test("before_send requires and forwards the cookieless server-hash fields", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const validProperties = {
    ...COOKIELESS_HASH_PROPERTIES,
    path: "/",
  };

  const result = beforeSend({
    uuid: "018f0000-0000-7000-8000-000000000006",
    event: "$pageview",
    properties: validProperties,
  });
  assert.ok(result);
  assert.equal(result.properties.$raw_user_agent, COOKIELESS_HASH_PROPERTIES.$raw_user_agent);
  assert.equal(result.properties.$host, COOKIELESS_HASH_PROPERTIES.$host);
  assert.equal("$ip" in result.properties, false);

  // Regression guard: if before_send ever goes back to rebuilding properties
  // from an allowlist that forgets these two keys, cookieless ingestion drops
  // every event again with zero warning-free indication beyond
  // cookieless_missing_user_agent / cookieless_missing_host.
  for (const missingKey of Object.keys(COOKIELESS_HASH_PROPERTIES)) {
    const withoutField = { ...validProperties };
    delete withoutField[missingKey];
    assert.equal(
      beforeSend({
        uuid: "018f0000-0000-7000-8000-000000000007",
        event: "$pageview",
        properties: withoutField,
      }),
      null,
      `before_send must drop events missing ${missingKey}`,
    );
  }

  for (const emptyKey of Object.keys(COOKIELESS_HASH_PROPERTIES)) {
    const withEmptyField = { ...validProperties, [emptyKey]: "" };
    assert.equal(
      beforeSend({
        uuid: "018f0000-0000-7000-8000-000000000008",
        event: "$pageview",
        properties: withEmptyField,
      }),
      null,
      `before_send must drop events with empty ${emptyKey}`,
    );
  }
});

test("surface is derived from the canonical path instead of hostile raw path data", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);

  assert.deepEqual(
    beforeSend({
      uuid: "018f0000-0000-7000-8000-000000000005",
      event: "$pageview",
      properties: { ...COOKIELESS_HASH_PROPERTIES, path: "/docs?utm_source=secret#private" },
    }),
    {
      uuid: "018f0000-0000-7000-8000-000000000005",
      event: "$pageview",
      properties: {
        token: "phc_public-token_123",
        schema_version: 1,
        site: "sockguard",
        surface: "docs",
        path: "/docs",
        $current_url: `${PRODUCTION_ORIGIN}/docs`,
        $pathname: "/docs",
        ...COOKIELESS_HASH_PROPERTIES,
      },
    },
  );
});

test("CTA events require an allowlisted tuple and retain no extra properties", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const base = {
    uuid: "018f0000-0000-7000-8000-000000000002",
    event: "cta activated",
    properties: {
      ...COOKIELESS_HASH_PROPERTIES,
      path: "/docs/security",
      cta_id: "github_repository",
      placement: "footer",
      element_text: "secret",
    },
  };

  assert.deepEqual(beforeSend(base), {
    uuid: base.uuid,
    event: "cta activated",
    properties: {
      token: "phc_public-token_123",
      schema_version: 1,
      site: "sockguard",
      surface: "docs",
      path: "/docs/security",
      cta_id: "github_repository",
      placement: "footer",
      ...COOKIELESS_HASH_PROPERTIES,
    },
  });
  assert.equal(
    beforeSend({
      ...base,
      properties: { ...base.properties, cta_id: "live_demo", placement: "hero" },
    }),
    null,
  );
});

test("web vitals keep only finite nonnegative allowlisted metric values", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const result = beforeSend({
    uuid: "018f0000-0000-7000-8000-000000000003",
    event: "$web_vitals",
    properties: {
      ...COOKIELESS_HASH_PROPERTIES,
      $current_url: `${PRODUCTION_ORIGIN}/docs?secret=yes#private`,
      $web_vitals_CLS_value: 0.01,
      $web_vitals_FCP_value: 123.4,
      $web_vitals_INP_value: -1,
      $web_vitals_LCP_value: Number.POSITIVE_INFINITY,
      $web_vitals_TTFB_value: 2,
      $web_vitals_LCP_event: { navigationEntry: "secret" },
    },
  });

  assert.deepEqual(result, {
    uuid: "018f0000-0000-7000-8000-000000000003",
    event: "$web_vitals",
    properties: {
      token: "phc_public-token_123",
      schema_version: 1,
      site: "sockguard",
      surface: "docs",
      path: "/docs",
      $web_vitals_CLS_value: 0.01,
      $web_vitals_FCP_value: 123.4,
      ...COOKIELESS_HASH_PROPERTIES,
    },
  });
  assert.equal(
    beforeSend({
      uuid: "018f0000-0000-7000-8000-000000000004",
      event: "$web_vitals",
      properties: { ...COOKIELESS_HASH_PROPERTIES, $current_url: PRODUCTION_ORIGIN },
    }),
    null,
  );
});

test("unknown events and invalid capture results are dropped", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);

  assert.equal(beforeSend(null), null);
  assert.equal(beforeSend({ uuid: "018f", event: "$pageview", properties: null }), null);
  assert.equal(beforeSend({ uuid: "018f", event: "$pageview", properties: [] }), null);
  assert.equal(
    beforeSend({ uuid: "018f", event: "$autocapture", properties: { path: "/" } }),
    null,
  );
});

test("CTA clicks forward utm_source only for our own exact test marker", () => {
  const beforeSend = createBeforeSend("phc_public-token_123", ROUTES);
  const click = (extra) =>
    beforeSend({
      uuid: "018f0000-0000-7000-8000-00000000000c",
      event: "cta activated",
      properties: {
        ...COOKIELESS_HASH_PROPERTIES,
        path: "/",
        cta_id: "install_tab",
        placement: "get_started",
        ...extra,
      },
    });
  const expected = {
    token: "phc_public-token_123",
    schema_version: 1,
    site: "sockguard",
    surface: "marketing",
    path: "/",
    cta_id: "install_tab",
    placement: "get_started",
    ...COOKIELESS_HASH_PROPERTIES,
  };

  assert.deepEqual(
    click({
      utm_source: "codeswhat-test",
      utm_medium: "referral",
      utm_campaign: "launch",
      utm_term: "proxy",
      utm_content: "sidebar",
      $referring_domain: "example.com",
    }).properties,
    { ...expected, utm_source: "codeswhat-test" },
  );

  for (const value of ["hn", " codeswhat-test ", "CODESWHAT-TEST", 42, ["codeswhat-test"]]) {
    assert.deepEqual(click({ utm_source: value }).properties, expected, `leaked ${String(value)}`);
  }
});
