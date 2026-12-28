import { initializeAnalytics } from "./lib/analytics.ts";
import { redirectLegacyFragment } from "./lib/configuration-fragment.ts";

// The router can restore its initial URL before the configuration page mounts.
window.addEventListener("hashchange", (event) => {
  redirectLegacyFragment(new URL(event.newURL).hash);
});

void initializeAnalytics();
