import type { ComparisonRouteRawConfig } from "@/lib/comparison-route-data/types";

export const cetusguardComparisonRouteData = {
  slug: "cetusguard",
  comparisonTable: `
Method + path filtering|Yes (regex)|Yes|tie
Query-string rule matching|Yes (regex, since v1.2.0)|Yes (per-key match.query)|tie
Remote TCP mTLS listener|Yes|Yes (TLS 1.3)|tie
Remote daemon upstream (TLS)|Yes (in production)|Yes (active/passive failover)|self
Multiple frontend listeners|Yes|Yes (Unix and/or TCP, listener-scoped TLS + profiles)|tie
Podman native libpod API|Yes|Yes (default-deny /libpod coverage)|tie
Config simplicity|Compact rule files|Full YAML config|competitor
Request body inspection|No|Yes (12+ resource types)|self
Per-client policies|No|Yes (CIDR + labels + cert selectors incl. SPKI + unix peer + header credentials)|self
Read-side redaction|No|Yes (visibility rules + JSON field redaction)|self
Signed policy bundles|No|Yes (cosign keyed + keyless, Rekor)|self
Container image trust|No|Yes (cosign + enforce / warn modes)|self
Prometheus metrics|No|Yes (opt-in, socket-proxy request metrics)|self
Rate limits|No|Yes (per-profile token-bucket)|self
Rollout modes (enforce / warn / audit)|No|Yes (per-profile shadow mode)|self
Audit log schema|No|Yes (opt-in, JSON schema + reason codes)|self
`,
  highlightsTable: `
shield|Request Body Inspection|CetusGuard rules match the method, path and (since v1.2.0) query string, but never the request body. Sockguard inspects request bodies, blocking exec commands by pattern, bind mounts by path, and more across 12+ resource types.
users|Per-Client Policies|CetusGuard applies the same regex rules to every caller. Sockguard assigns different policies per CIDR range, Docker label, TLS certificate selector (including SPKI pinning), or Unix peer credential.
key|Signed Policy Bundles|Sockguard verifies policy files with cosign keyed or keyless signatures and Rekor transparency log inclusion. An unsigned or tampered bundle is rejected before any request is evaluated.
fingerprint|Container Image Trust|Sockguard enforces image signatures at deployment time, blocking container or swarm-service creates whose images aren't signed or don't match a trusted digest. CetusGuard has no image-trust layer.
activity|Prometheus Metrics|Sockguard exports socket-proxy request metrics, deny counts, and latency histograms. CetusGuard has no built-in metrics endpoint.
layers|Rollout Modes|Sockguard's per-profile rollout modes (enforce / warn / audit) let you shadow-test strict rules before they block anything. CetusGuard is enforce-only.
`,
  highlightIconMap: {
    shield: "shield-check",
    users: "users-three",
    key: "key",
    fingerprint: "fingerprint",
    activity: "heartbeat",
    layers: "stack",
  },
  metadataTitle: "CetusGuard alternative: Sockguard vs CetusGuard",
  metadataDescription:
    "Sockguard as a CetusGuard alternative. CetusGuard pioneered regex-based Docker socket filtering with two-way mTLS; Sockguard adds request body inspection, per-client policies, signed bundles, and Prometheus metrics.",
  metadataKeywords: [
    "cetusguard vs sockguard",
    "cetusguard alternative",
    "cetusguard replacement",
    "docker socket proxy mtls comparison",
    "docker socket proxy regex rules",
    "docker socket proxy body inspection",
    "docker socket proxy signed policies",
  ],
  openGraphDescription:
    "CetusGuard pioneered regex-based filtering with two-way mTLS. See how Sockguard adds body inspection, per-client policies, signed bundles, and Prometheus metrics.",
  twitterDescription: "Compare CetusGuard and Sockguard for Docker socket filtering.",
  competitorName: "CetusGuard",
  competitorTool: "cetusguard",
  heroTitle: "Sockguard: a CetusGuard alternative",
  heroDescription: (
    <p>
      Sockguard is a CetusGuard alternative that keeps the mTLS baseline. CetusGuard pioneered
      regex-based Docker socket filtering with two-way mTLS, a genuinely stronger security baseline
      than ENV-var proxies. Sockguard matches the mTLS listener and adds{" "}
      <strong>
        request body inspection, per-client certificate selectors, signed policy bundles, and
        Prometheus metrics
      </strong>
      . Sockguard now ships remote daemon TLS too, with health-checked active/passive failover
      across redundant endpoints, which CetusGuard doesn&apos;t have.
    </p>
  ),
  migrationTitle: "Coming from CetusGuard?",
  migrationDescription:
    "Your regex path rules translate into Sockguard's glob rule blocks, since Sockguard matches paths with a glob dialect compiled to specialised matchers, literal, match-all, trailing-deep or per-segment, with regex only as the fallback, rather than with operator-supplied regex, and your mTLS keypairs carry over. Sockguard's listener requires TLS 1.3 where CetusGuard accepted TLS 1.2, so upgrade any client that can't negotiate 1.3 before cutover. Then swap the image and enable body inspection and per-client profiles at your own pace.",
  jsonLdName: "CetusGuard alternative: Sockguard vs CetusGuard",
  jsonLdDescription: "Sockguard as a CetusGuard alternative.",
} satisfies ComparisonRouteRawConfig;
