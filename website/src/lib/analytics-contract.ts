export const POSTHOG_API_HOST = "https://e.codeswhat.com";
export const POSTHOG_UI_HOST = "https://us.posthog.com";
export const PRODUCTION_ORIGIN = "https://getsockguard.com";

const PROJECT_TOKEN_PATTERN = /^phc_[A-Za-z0-9_-]+$/u;
const OTHER_PATH = "/_other";
const COOKIELESS_DISTINCT_ID = "$posthog_cookieless";

const ALLOWED_CTA_TUPLES = new Set([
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

const WEB_VITAL_KEYS = [
  "$web_vitals_CLS_value",
  "$web_vitals_FCP_value",
  "$web_vitals_INP_value",
  "$web_vitals_LCP_value",
] as const;

// Acquisition attribution. posthog-js is allowed to collect campaign params and
// the referrer, but only the campaign values and the referrer's HOSTNAME are
// forwarded. $referrer itself is never copied onto the outgoing properties: a
// full referrer URL can carry a path from a private page, and createBeforeSend
// builds its result from a fresh object, so anything not copied here cannot
// reach the wire. Click identifiers (gclid, fbclid, msclkid, ...) are
// deliberately excluded — they are per-click identifiers, not campaign labels.
const CAMPAIGN_KEYS = [
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
] as const;

const MAX_ACQUISITION_VALUE_LENGTH = 200;

// The one campaign value clicks may carry, matched exactly, so our own test
// clicks can be filtered out. Real visitors' clicks carry no acquisition data.
const TEST_UTM_SOURCE = "codeswhat-test";

// posthog-js reports direct traffic with this sentinel rather than a hostname.
const DIRECT_REFERRER = "$direct";

// A bare hostname: dot-separated LDH labels, no scheme, credentials, port,
// path, or query. Anything else is dropped rather than trimmed, so a
// surprising $referring_domain shape fails closed instead of leaking a path.
const HOSTNAME_PATTERN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/u;

function sanitizeCampaignValue(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed === "" || trimmed.length > MAX_ACQUISITION_VALUE_LENGTH) {
    return null;
  }
  return trimmed;
}

function sanitizeReferringDomain(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed === DIRECT_REFERRER) {
    return trimmed;
  }
  if (trimmed === "" || trimmed.length > MAX_ACQUISITION_VALUE_LENGTH) {
    return null;
  }
  const lowered = trimmed.toLowerCase();
  return HOSTNAME_PATTERN.test(lowered) ? lowered : null;
}

function applyAcquisitionProperties(properties: CaptureProperties, input: CaptureProperties): void {
  const referringDomain = sanitizeReferringDomain(input.$referring_domain);
  if (referringDomain !== null) {
    properties.$referring_domain = referringDomain;
  }
  for (const key of CAMPAIGN_KEYS) {
    const value = sanitizeCampaignValue(input[key]);
    if (value !== null) {
      properties[key] = value;
    }
  }
}

export type AnalyticsConfig = {
  token: string;
  apiHost: typeof POSTHOG_API_HOST;
  uiHost: typeof POSTHOG_UI_HOST;
};

export type AnalyticsEnvironment = {
  NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN?: string;
  NEXT_PUBLIC_POSTHOG_HOST?: string;
  NEXT_PUBLIC_POSTHOG_UI_HOST?: string;
};

export type AnalyticsSurface = "marketing" | "docs";
export type AnalyticsCtaId =
  | "docs_root"
  | "github_repository"
  | "community_discord"
  | "install_tab"
  | "install_quick"
  | "install_secure";
export type AnalyticsCtaPlacement =
  | "header"
  | "hero"
  | "comparison"
  | "get_started"
  | "footer"
  | "star_history";

type CaptureProperties = Record<string, unknown>;

type CaptureResult = {
  uuid: string;
  event: string;
  properties: CaptureProperties;
  timestamp?: Date;
  $set?: CaptureProperties;
  $set_once?: CaptureProperties;
  $unset?: string[];
};

export function getAnalyticsConfig(env: AnalyticsEnvironment): AnalyticsConfig | null {
  const token = env.NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN;
  if (
    typeof token !== "string" ||
    !PROJECT_TOKEN_PATTERN.test(token) ||
    env.NEXT_PUBLIC_POSTHOG_HOST !== POSTHOG_API_HOST ||
    env.NEXT_PUBLIC_POSTHOG_UI_HOST !== POSTHOG_UI_HOST
  ) {
    return null;
  }

  return {
    token,
    apiHost: POSTHOG_API_HOST,
    uiHost: POSTHOG_UI_HOST,
  };
}

export function canonicalizePathname(rawPathname: unknown, routes: ReadonlySet<string>): string {
  if (
    typeof rawPathname !== "string" ||
    !rawPathname.startsWith("/") ||
    rawPathname.startsWith("//")
  ) {
    return OTHER_PATH;
  }

  const queryIndex = rawPathname.indexOf("?");
  const hashIndex = rawPathname.indexOf("#");
  const boundary = Math.min(
    queryIndex === -1 ? rawPathname.length : queryIndex,
    hashIndex === -1 ? rawPathname.length : hashIndex,
  );
  const withoutSecrets = rawPathname.slice(0, boundary);
  const normalized = withoutSecrets === "/" ? withoutSecrets : withoutSecrets.replace(/\/+$/u, "");

  return routes.has(normalized) ? normalized : OTHER_PATH;
}

export function getSurface(rawPathname: unknown): AnalyticsSurface {
  if (
    typeof rawPathname === "string" &&
    (rawPathname === "/docs" || rawPathname.startsWith("/docs/"))
  ) {
    return "docs";
  }
  return "marketing";
}

export function toPublicDocsPathname(rawPathname: unknown): unknown {
  if (
    typeof rawPathname !== "string" ||
    !rawPathname.startsWith("/") ||
    rawPathname.startsWith("//") ||
    rawPathname === "/docs" ||
    rawPathname.startsWith("/docs/")
  ) {
    return rawPathname;
  }

  return rawPathname === "/" ? "/docs" : `/docs${rawPathname}`;
}

export function isAllowedCta(surface: unknown, ctaId: unknown, placement: unknown): boolean {
  return (
    typeof surface === "string" &&
    typeof ctaId === "string" &&
    typeof placement === "string" &&
    ALLOWED_CTA_TUPLES.has(`${surface}\0${ctaId}\0${placement}`)
  );
}

function getRawPath(properties: CaptureProperties): unknown {
  if (typeof properties.path === "string") {
    return properties.path;
  }
  if (typeof properties.$current_url !== "string") {
    return undefined;
  }

  try {
    return new URL(properties.$current_url).pathname;
  } catch {
    return undefined;
  }
}

function createCommonProperties(
  token: string,
  input: CaptureProperties,
  rawPath: unknown,
  routes: ReadonlySet<string>,
): CaptureProperties {
  const path = canonicalizePathname(rawPath, routes);
  const properties: CaptureProperties = {
    token,
  };

  if (input.distinct_id === COOKIELESS_DISTINCT_ID) {
    properties.distinct_id = COOKIELESS_DISTINCT_ID;
  }
  if (input.$cookieless_mode === true) {
    properties.$cookieless_mode = true;
  }
  if (input.$process_person_profile === false) {
    properties.$process_person_profile = false;
  }

  properties.schema_version = 1;
  properties.site = "sockguard";
  properties.surface = getSurface(path);
  properties.path = path;

  return properties;
}

// Rebuilds the envelope from scratch. Omitting $set and $set_once is
// deliberate and load-bearing, not an oversight: with save_referrer on,
// posthog-js attaches a top-level $set_once carrying $initial_referrer,
// which is the FULL referrer URL including path and query. Copying those
// fields through to "complete" the CaptureResult type would leak exactly
// what applyAcquisitionProperties exists to prevent. Pinned by
// "person-property envelopes never reach the wire" in
// scripts/analytics-contract.test.mjs.
function createCaptureResult(input: CaptureResult, properties: CaptureProperties): CaptureResult {
  const result: CaptureResult = {
    uuid: input.uuid,
    event: input.event,
    properties,
  };

  if (input.timestamp instanceof Date && Number.isFinite(input.timestamp.getTime())) {
    result.timestamp = input.timestamp;
  }

  return result;
}

export function createBeforeSend(token: string, routes: ReadonlySet<string>) {
  return (input: CaptureResult | null): CaptureResult | null => {
    if (
      input === null ||
      typeof input !== "object" ||
      input.properties === null ||
      typeof input.properties !== "object" ||
      Array.isArray(input.properties)
    ) {
      return null;
    }

    // PostHog's cookieless server-hash ingestion reads $raw_user_agent and
    // $host straight off event properties and drops the event (silently,
    // with a cookieless_missing_user_agent / cookieless_missing_host
    // ingestion warning) if either is absent. Require and forward both.
    // $ip is intentionally never forwarded: PostHog's capture service fills
    // it in server-side from the request connection.
    const rawUserAgent = input.properties.$raw_user_agent;
    const host = input.properties.$host;
    if (
      typeof rawUserAgent !== "string" ||
      rawUserAgent === "" ||
      typeof host !== "string" ||
      host === ""
    ) {
      return null;
    }

    const rawPath = getRawPath(input.properties);
    const properties = createCommonProperties(token, input.properties, rawPath, routes);
    properties.$raw_user_agent = rawUserAgent;
    properties.$host = host;

    if (input.event === "$pageview" || input.event === "$pageleave") {
      properties.$current_url = `${PRODUCTION_ORIGIN}${properties.path}`;
      properties.$pathname = properties.path;
      applyAcquisitionProperties(properties, input.properties);
      return createCaptureResult(input, properties);
    }

    if (input.event === "cta activated") {
      if (!isAllowedCta(properties.surface, input.properties.cta_id, input.properties.placement)) {
        return null;
      }
      properties.cta_id = input.properties.cta_id;
      properties.placement = input.properties.placement;
      if (input.properties.utm_source === TEST_UTM_SOURCE) {
        properties.utm_source = TEST_UTM_SOURCE;
      }
      return createCaptureResult(input, properties);
    }

    if (input.event === "$web_vitals") {
      let metricCount = 0;
      for (const key of WEB_VITAL_KEYS) {
        const value = input.properties[key];
        if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
          properties[key] = value;
          metricCount += 1;
        }
      }
      if (metricCount === 0) {
        return null;
      }
      return createCaptureResult(input, properties);
    }

    return null;
  };
}
