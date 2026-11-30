/**
 * Single source of truth for site identity, branding, and external URLs.
 *
 * This is the per-site config consumed by the shared CodesWhat shell chrome
 * (header, footer, background, layout, metadata). To re-skin the shell for
 * another site, edit only this file — every component and route reads from here.
 */

const githubOwner = "CodesWhat";
const githubRepo = "sockguard";

export const SITE_CONFIG = {
  /** Brand name shown in the header, footer, and metadata. */
  name: "Sockguard",
  /** Current release version shown in the hero badge. */
  version: "2.4.10",
  /** Explicit placeholders and real toolchain version used by the hand-rendered CLI demo. */
  cliDemo: {
    commit: "<sha>",
    built: "<rfc3339>",
    goVersion: "go1.27.4",
    logTime: "<rfc3339>",
  },
  /** Short product tagline used in page titles and OG metadata. */
  tagline: "Control what gets through",
  /** Default <title>, OpenGraph and Twitter title. Carries the category for search. */
  title: "Sockguard - Docker socket proxy that controls what gets through",
  /** Default meta / OpenGraph / Twitter description. */
  description:
    "Sockguard is CodesWhat's default-deny Docker socket proxy, built in Go. Filter Docker API requests by method, path, and body, then layer on signed policy bundles, per-profile rollout modes, rate limits, hot-reload, and Prometheus metrics.",
  /**
   * Production host (no protocol, no trailing slash). The apex getsockguard.com
   * 307-redirects here, so this is the one canonical host for canonical links,
   * og:url, JSON-LD, the sitemap, robots and security.txt.
   */
  domain: "www.getsockguard.com",
  /** GitHub owner/org. */
  githubOwner,
  /** GitHub repository name. */
  githubRepo,
  /** Twitter/X handle for the twitter:creator card. */
  twitterCreator: "@codeswhat",
  /** Twitter/X profile URL (used in JSON-LD sameAs). */
  twitterUrl: "https://twitter.com/codeswhat",
  /** CodesWhat Discord community invite URL. */
  discordUrl: "https://discord.gg/mWHCPJRzSx",
  /** Logo asset in /public. */
  logo: "/sockguard-logo.png",
  /** Whether the logo inverts in dark mode (adds `dark:invert`). */
  logoInvertOnDark: false,
  /** Default OpenGraph / Twitter share image in /public (1200x630 banner). */
  ogImage: "/og-image.png",
  /** OpenGraph locale. */
  locale: "en_US",
  /** Live demo URL (overridable per-environment via NEXT_PUBLIC_DEMO_URL). Empty = no demo. */
  demoUrl: "",
  /** Docker Hub image, "owner/name". */
  dockerImage: "codeswhat/sockguard",
  /** License link shown in the footer. */
  licenseUrl: "https://opensource.org/license/mit",
  /** Prefix for localStorage keys (keeps multi-site deploys from colliding). */
  storagePrefix: "sg",
} as const;

/** "owner/repo" slug — used in shields.io / OpenSSF scorecard badge URLs. */
export const REPO_SLUG = `${SITE_CONFIG.githubOwner}/${SITE_CONFIG.githubRepo}`;
/** Canonical GitHub repository URL. */
export const GITHUB_URL = `https://github.com/${REPO_SLUG}`;
/** GitHub releases page. */
export const GITHUB_RELEASES_URL = `${GITHUB_URL}/releases`;
/** Docker Hub repository URL. */
export const DOCKER_HUB_URL = `https://hub.docker.com/r/${SITE_CONFIG.dockerImage}`;

/**
 * Site base URL. Prefers NEXT_PUBLIC_SITE_URL (Vercel/preview deploys),
 * falls back to the configured production domain. `||` (not `??`) so a
 * set-but-empty env var falls back too.
 */
export const BASE_URL = process.env.NEXT_PUBLIC_SITE_URL || `https://${SITE_CONFIG.domain}`;
