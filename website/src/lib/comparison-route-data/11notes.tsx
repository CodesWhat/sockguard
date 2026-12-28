import type { ComparisonRouteRawConfig } from "@/lib/comparison-route-data/types";

export const elevenNotesComparisonRouteData = {
  slug: "11notes",
  comparisonTable: `
Method + path filtering|Read-only by default (opt-in containers-only mode)|Yes|self
Read-only focus|Yes (read-only by default; opt-in containers-only mode allows start/stop)|Configurable (read + controlled write)|competitor
Zero-config|Yes (no file needed)|Partial (Tecnativa-compat env vars work with no file; YAML needed beyond that)|tie
Attack surface|Minimal (read-only by default)|Broader (configurable)|competitor
Request body inspection|No|Yes (12+ resource types)|self
Per-client policies|No|Yes (CIDR + labels + cert selectors incl. SPKI + unix peer + header credentials)|self
Write API control|Limited (blocks writes by default; opt-in mode allows container start/stop only)|Yes (default-deny + granular rules)|self
Read-side redaction|Partial (targets 7 risky GETs; the image-export pattern misses both real export shapes; its image-inspect misfire, 11notes #12, was fixed in v2.1.6)|Full (visibility rules + JSON field redaction)|self
Signed policy bundles|No|Yes (cosign keyed + keyless, Rekor)|self
Container image trust|No|Yes (cosign + enforce / warn modes)|self
Prometheus metrics|No|Yes (opt-in, socket-proxy request metrics)|self
Rate limits|No|Yes (per-profile token-bucket)|self
Audit log schema|No|Yes (opt-in, JSON schema + reason codes)|self
`,
  highlightsTable: `
shield|Configurable Default-Deny|11notes is read-only by default, and its opt-in containers-only mode allows nothing beyond container start and stop. Sockguard starts default-deny and lets you open exactly the operations you need with explicit rules, so CI can run containers while monitoring only reads metrics.
eye|Full Read-Side Redaction|11notes targets 7 risky GET endpoints, but its image-export pattern matches neither the single-image nor the multi-image export request shape, and the same style of pattern misfired on image inspect in 11notes issue #12 (fixed in v2.1.6). Sockguard goes further with visibility rules and JSON field redaction, so callers only see the labels, environment variables, and mount paths their policy allows.
users|Per-Client Policies|11notes applies the same mode to every caller, read-only or containers-only. Sockguard assigns different policies per CIDR range, Docker label, TLS certificate selector, or Unix peer credential.
fingerprint|Container Image Trust|Sockguard enforces image signatures at deployment time, blocking container or swarm-service creates whose images aren't signed or don't match a trusted digest. 11notes has no image-trust layer.
key|Signed Policy Bundles|Sockguard verifies policy files with cosign keyed or keyless signatures and Rekor inclusion. Policy tampering is caught before any request is evaluated.
activity|Prometheus Metrics|Sockguard exports socket-proxy request metrics, deny counts, and latency histograms. 11notes has no metrics. Its watchdog checks Docker every 10 seconds and logs changes.
`,
  highlightIconMap: {
    shield: "shield-check",
    eye: "eye",
    users: "users-three",
    fingerprint: "fingerprint",
    key: "key",
    activity: "heartbeat",
  },
  metadataTitle: "11notes docker-socket-proxy alternative: Sockguard vs 11notes",
  metadataDescription:
    "Sockguard as an 11notes docker-socket-proxy alternative. 11notes is read-only by default with an opt-in containers-only mode and almost no config; Sockguard adds a configurable default-deny policy engine, per-client policies, and signed bundles.",
  metadataKeywords: [
    "11notes docker-socket-proxy vs sockguard",
    "11notes alternative",
    "11notes docker socket proxy alternative",
    "docker socket proxy read-only alternative",
    "docker socket proxy default-deny",
    "docker socket proxy minimal",
  ],
  openGraphDescription:
    "11notes is a minimal proxy, read-only by default with an opt-in containers-only mode. See how Sockguard adds configurable default-deny rules, per-client policies, and signed bundles.",
  twitterDescription:
    "Compare 11notes docker-socket-proxy and Sockguard for Docker socket filtering.",
  competitorName: "11notes",
  competitorTool: "elevenNotes",
  heroTitle: "Sockguard: an 11notes docker-socket-proxy alternative",
  heroDescription: (
    <p>
      Sockguard is an 11notes docker-socket-proxy alternative for when a fixed policy is too narrow.
      11notes takes the most opinionated approach to socket security: by default it allows most
      Docker API reads except a fixed set of sensitive endpoints and blocks every write, and an
      opt-in containers-only mode allows container start and stop and nothing else. Sockguard takes
      a different approach: a <strong>configurable default-deny policy engine</strong> for reads and
      controlled writes, with per-client policies, signed bundles, and image trust verification.
    </p>
  ),
  highlightsSubheading: "Where Sockguard goes further than 11notes.",
  migrationGuide: "from-11notesdocker-socket-proxy",
  migrationTitle: "Coming from 11notes?",
  migrationDescription:
    "Start with Sockguard's read-only preset, explicitly allow only the reads your client needs, then open write operations with rules scoped to trusted profiles. Unlike 11notes' fixed allow-most-reads policy, Sockguard requires you to choose the permitted surface.",
  jsonLdName: "11notes docker-socket-proxy alternative: Sockguard vs 11notes",
  jsonLdDescription: "Sockguard as an 11notes docker-socket-proxy alternative.",
} satisfies ComparisonRouteRawConfig;
