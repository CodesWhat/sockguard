import type { PostHogConfig } from "posthog-js";

import {
  type AnalyticsEnvironment,
  canonicalizePathname,
  createBeforeSend,
  getAnalyticsConfig,
  getSurface,
  isAllowedCta,
  POSTHOG_API_HOST,
  POSTHOG_UI_HOST,
  PRODUCTION_ORIGIN,
} from "./analytics-contract.ts";

type AnalyticsProperties = Record<string, unknown>;

type PostHogClient = {
  init: (token: string, options: PostHogOptions) => unknown;
  capture: (event: string, properties: AnalyticsProperties) => unknown;
};

type PostHogOptions = {
  api_host: typeof POSTHOG_API_HOST;
  ui_host: typeof POSTHOG_UI_HOST;
  autocapture: false;
  rageclick: false;
  capture_pageview: false;
  capture_pageleave: true;
  disable_session_recording: true;
  capture_heatmaps: false;
  capture_dead_clicks: false;
  capture_exceptions: false;
  disable_surveys: true;
  disable_surveys_automatic_display: true;
  disable_product_tours: true;
  disable_web_experiments: true;
  advanced_disable_flags: true;
  person_profiles: "never";
  cookieless_mode: "always";
  persistence: "memory";
  disable_persistence: true;
  respect_dnt: true;
  save_referrer: true;
  save_campaign_params: true;
  disable_capture_url_hashes: true;
  disable_scroll_properties: true;
  mask_all_element_attributes: true;
  mask_all_text: true;
  capture_performance: {
    network_timing: false;
    web_vitals: true;
    web_vitals_allowed_metrics: ["CLS", "FCP", "INP", "LCP"];
    web_vitals_attribution: false;
  };
  before_send: ReturnType<typeof createBeforeSend>;
};

type QueuedCapture = [event: string, properties: AnalyticsProperties];

type AnalyticsRuntimeOptions = {
  env: AnalyticsEnvironment;
  routes: ReadonlySet<string>;
  hasPrivacyOptOut: () => boolean;
  loadPostHog: () => Promise<PostHogClient>;
};

const ANALYTICS_RUNTIME_KEY = Symbol.for("codeswhat.sockguard.analytics-runtime");

export function detectPrivacyOptOut(
  nav?: { doNotTrack?: string | null; globalPrivacyControl?: boolean },
  win?: { doNotTrack?: string | null },
): boolean {
  return nav?.doNotTrack === "1" || win?.doNotTrack === "1" || nav?.globalPrivacyControl === true;
}

function analyticsAllowed(hasPrivacyOptOut: () => boolean): boolean {
  const hostname = globalThis.window?.location?.hostname;
  return (
    (hostname === "www.getsockguard.com" || hostname === "getsockguard.com") && !hasPrivacyOptOut()
  );
}

export function createPostHogOptions(
  token: string,
  routes: ReadonlySet<string>,
  hasPrivacyOptOut: () => boolean,
): PostHogOptions {
  const beforeSend = createBeforeSend(token, routes);

  return {
    api_host: POSTHOG_API_HOST,
    ui_host: POSTHOG_UI_HOST,
    autocapture: false,
    rageclick: false,
    capture_pageview: false,
    capture_pageleave: true,
    disable_session_recording: true,
    capture_heatmaps: false,
    capture_dead_clicks: false,
    capture_exceptions: false,
    disable_surveys: true,
    disable_surveys_automatic_display: true,
    disable_product_tours: true,
    disable_web_experiments: true,
    advanced_disable_flags: true,
    person_profiles: "never",
    cookieless_mode: "always",
    persistence: "memory",
    disable_persistence: true,
    respect_dnt: true,
    save_referrer: true,
    save_campaign_params: true,
    disable_capture_url_hashes: true,
    disable_scroll_properties: true,
    mask_all_element_attributes: true,
    mask_all_text: true,
    capture_performance: {
      network_timing: false,
      web_vitals: true,
      web_vitals_allowed_metrics: ["CLS", "FCP", "INP", "LCP"],
      web_vitals_attribution: false,
    },
    // posthog-js's is_capturing() returns true in cookieless_mode "always"
    // before it looks at respect_dnt, so re-check DNT and GPC on every send.
    before_send: (input: Parameters<typeof beforeSend>[0]) =>
      analyticsAllowed(hasPrivacyOptOut) ? beforeSend(input) : null,
  } satisfies PostHogOptions & Partial<PostHogConfig>;
}

export function createAnalyticsRuntime({
  env,
  routes,
  hasPrivacyOptOut,
  loadPostHog,
}: AnalyticsRuntimeOptions) {
  let state: "idle" | "loading" | "ready" | "disabled" = "idle";
  let client: PostHogClient | null = null;
  let initialization: Promise<void> | null = null;
  const queue: QueuedCapture[] = [];

  function dispatch(event: string, properties: AnalyticsProperties) {
    if (!analyticsAllowed(hasPrivacyOptOut)) return;
    if (state === "ready" && client !== null) {
      client.capture(event, properties);
    } else if (state === "idle" || state === "loading") {
      queue.push([event, properties]);
    }
  }

  function capturePageview(rawPathname: unknown) {
    const path = canonicalizePathname(rawPathname, routes);
    dispatch("$pageview", {
      path,
      surface: getSurface(path),
      $current_url: `${PRODUCTION_ORIGIN}${path}`,
    });
  }

  function captureCta(rawPathname: unknown, ctaId: unknown, placement: unknown) {
    const path = canonicalizePathname(rawPathname, routes);
    const surface = getSurface(path);
    if (!isAllowedCta(surface, ctaId, placement)) {
      return;
    }
    dispatch("cta activated", {
      path,
      surface,
      cta_id: ctaId,
      placement,
    });
  }

  function initialize(): Promise<void> {
    if (initialization !== null) {
      return initialization;
    }

    const config = getAnalyticsConfig(env);
    if (config === null || !analyticsAllowed(hasPrivacyOptOut)) {
      queue.length = 0;
      state = "disabled";
      initialization = Promise.resolve();
      return initialization;
    }

    state = "loading";
    initialization = loadPostHog()
      .then((loadedClient) => {
        if (!analyticsAllowed(hasPrivacyOptOut)) {
          queue.length = 0;
          state = "disabled";
          return;
        }
        loadedClient.init(
          config.token,
          createPostHogOptions(config.token, routes, hasPrivacyOptOut),
        );
        client = loadedClient;
        state = "ready";
        for (const [event, properties] of queue.splice(0)) {
          client.capture(event, properties);
        }
      })
      .catch(() => {
        queue.length = 0;
        state = "disabled";
        client = null;
      });

    return initialization;
  }

  return {
    initialize,
    capturePageview,
    captureCta,
  };
}

export function getOrCreateAnalyticsRuntime(
  options: AnalyticsRuntimeOptions,
  scope: Record<PropertyKey, unknown> = globalThis as unknown as Record<PropertyKey, unknown>,
) {
  const existing = scope[ANALYTICS_RUNTIME_KEY];
  if (existing !== undefined) {
    return existing as ReturnType<typeof createAnalyticsRuntime>;
  }

  const runtime = createAnalyticsRuntime(options);
  scope[ANALYTICS_RUNTIME_KEY] = runtime;
  return runtime;
}
