import type { ComparisonRouteRawConfig } from "@/lib/comparison-route-data/types";

export const yorvogateComparisonRouteData = {
  slug: "yorvogate",
  comparisonTable: `
Method + path filtering|Yes (endpoint groups on trusted listeners, per-endpoint rules per scope)|Yes|tie
Request body inspection|Yes (bodies decoded into the Docker Engine's own types, unknown fields refused, MemorySwap checked)|Yes (12+ resource types)|tie
Query-string rule matching|Yes (per-endpoint query parameter allowlist, any other refused)|Yes (per-key match.query)|tie
Per-client policies|Yes (scopes by token, client certificate or own socket, optional peer user)|Yes (CIDR + labels + cert selectors incl. SPKI + unix peer + header credentials)|tie
Resource owner labels|Yes (per-scope owner label and name prefixes)|Yes (workload + control plane)|tie
Remote TCP mTLS (listener)|Yes (TLS 1.3, mTLS required off loopback unless plaintext is acknowledged)|Yes (TLS 1.3)|tie
Remote daemon upstream (TLS)|No (upstream must be a unix socket)|Yes (active/passive failover)|self
Read-side visibility / redaction|Partial (lists limited to the scope's own objects; info and version are allow-lists)|Yes (visibility rules + JSON field redaction)|self
Prometheus metrics|Yes (admin listener, loopback or unix socket)|Yes (opt-in, socket-proxy request metrics)|tie
Rate limits / concurrency caps|Partial (per-scope in-flight request and connection limits, no rate limit over time)|Yes (per-profile token-bucket)|self
Rollout modes (enforce / warn / audit)|No (none documented at v0.5.3)|Yes (per-profile shadow mode)|self
Operator approval of held requests|Yes (bounded scope policy, single-use approvals, Unix admin socket, signed webhook)|Yes (opt-in: hold rules, digest-bound single-use approvals, approve-and-remember rule suggestions, signed notify-only webhook, CLI)|tie
Signed policy bundles|No (releases are cosign-signed, policy bundles are not documented)|Yes (cosign keyed + keyless, Rekor)|self
Container image trust|Partial (pull registry and platform allowlists, image load name checks, no signature verification documented)|Yes (cosign + enforce / warn modes)|self
Podman native libpod API|No (not documented, certified for Docker Engine 29 only)|Yes (default-deny /libpod coverage)|self
Unknown request-body fields|Yes (always refused, no warn mode or exception list documented)|Yes (opt-in: allow, warn or deny, with an allowed_unknown_fields exception list; allow is the default)|tie
Internal-network-only containers (agent sandbox)|Yes (egress: none per scope or listener, builders included, containers on other networks can't start)|Yes (opt-in require_internal_networks on Docker create, network connect and builds, BuildKit included)|tie
Reason codes in refusal bodies|Yes (code, field and allowed values in every refusal)|Yes (reason_code in the body with deny_verbosity: code or verbose, per client if you like; minimal is the default and leaves it out, logs keep it)|tie
Resource ceilings (memory / CPU / PIDs)|Partial (memory and PIDs on scoped listeners, no CPU cap)|Yes (opt-in: memory, CPU and PIDs on creates, updates and Swarm services)|self
Image pull platform allowlist|Yes (host platform plus a list, scoped listeners)|Yes (opt-in: allowed_platforms)|tie
Container healthcheck|Partial (health endpoints on the admin listener)|Yes (built into the image, checks Docker through /health)|self
Tecnativa env compat|No|Yes|self
Config simplicity|Per-scope JSON files plus one YAML file|Full YAML config|tie
`,
  highlightsTable: `
shield|Different Models|YorvoGate gives each caller a scope (a Compose project, by token header, dedicated socket or client certificate) on a scoped listener, and keeps trusted listeners for endpoint groups. Sockguard uses ordered rules and per-client profiles. Which fits depends on whether you think in tenants or in rules.
key|Signed Policy Bundles|Sockguard verifies policy files with cosign keyed or keyless signatures and Rekor inclusion. YorvoGate signs its releases, and its documentation describes no signed policy files.
fingerprint|Container Image Trust|Sockguard can enforce image signatures on container and service creates. YorvoGate limits pull registries and platforms and checks names in loaded image archives, and documents no signature verification.
layers|Rollout Modes|Sockguard's per-profile rollout modes (enforce / warn / audit) let you shadow-test strict rules before they block anything. YorvoGate's documentation describes no such mode.
activity|Remote Upstream and Podman|Sockguard can reach a remote TLS daemon with failover and covers the libpod API. YorvoGate takes a unix-socket upstream, documents certification for Docker Engine 29 only, and its own comparison doc lists Podman and Swarm as unsupported.
users|Scope Isolation|YorvoGate documents per-scope in-flight request, connection and image-load bounds, and answers another scope's objects as Docker answers objects that don't exist. Sockguard's per-profile limits and owner labels cover similar ground, and we haven't compared the two under load.
`,
  highlightIconMap: {
    shield: "shield-check",
    key: "key",
    fingerprint: "fingerprint",
    layers: "stack",
    activity: "heartbeat",
    users: "users-three",
  },
  metadataTitle: "YorvoGate alternative: Sockguard vs YorvoGate",
  metadataDescription:
    "Sockguard as a YorvoGate alternative. Compare request inspection, scope isolation, and operator approvals using YorvoGate v0.5.3 and Sockguard.",
  metadataKeywords: [
    "yorvogate vs sockguard",
    "yorvogate alternative",
    "docker api policy gate comparison",
    "docker socket proxy body inspection",
    "docker socket proxy per-client scopes",
    "docker socket proxy signed policies",
  ],
  openGraphDescription:
    "Compare request inspection, scope isolation, and operator approvals in YorvoGate v0.5.3 and Sockguard.",
  twitterDescription: "Compare YorvoGate and Sockguard for Docker API policy enforcement.",
  competitorName: "YorvoGate",
  competitorTool: "yorvogate",
  heroTitle: "Sockguard: a YorvoGate alternative",
  heroDescription: (
    <>
      <p>
        Sockguard is a YorvoGate alternative that checks Docker requests against client policies.
        YorvoGate scopes each client to its own Compose project. Both support operator approvals.
      </p>
      <details>
        <summary>Versions, scope and sources</summary>
        <p>
          Sockguard is a YorvoGate alternative for teams that want body-inspecting Docker API
          policy. YorvoGate (Apache-2.0, first released November 2026) scopes each client to its own
          Compose project. YorvoGate v0.5.0 added approvals over a Unix admin socket for requests
          within a second, wider scope policy, a signed approvals webhook, scope expiry with
          optional cleanup of owned objects, machine-readable refusal codes, MemorySwap checks,
          per-scope in-flight limits and an admin metrics endpoint. Sockguard also has operator
          approvals, with explicitly configured hold rules and single-use approvals on a dedicated
          Unix or mutual TLS admin listener, a signed notify-only webhook and header-credential
          client identity, plus approve-and-remember rule suggestions and Podman and Swarm coverage.
          These claims were checked against YorvoGate v0.5.3. This comparison uses the
          projects&apos; documentation.{" "}
          <a href="https://github.com/yorvolabs/yorvogate/releases/tag/v0.5.3">
            YorvoGate v0.5.3 release notes
          </a>
        </p>
      </details>
    </>
  ),
  highlightsSubheading: "How Sockguard and YorvoGate differ.",
  migrationTitle: "Coming from YorvoGate?",
  migrationDescription:
    "There's no automatic translation. A YorvoGate scope (token hash, owner label, name prefixes) maps to a Sockguard client profile with an owner label, and its trusted-listener endpoint groups map to rule blocks. Sockguard's policy model is rule lists, so expect to rewrite the scope files by hand and to start from a bundled preset. YorvoGate documents Docker Engine 29 as its only certified major, so check your daemon version on either side.",
  jsonLdName: "YorvoGate alternative: Sockguard vs YorvoGate",
  jsonLdDescription: "Sockguard as a YorvoGate alternative.",
} satisfies ComparisonRouteRawConfig;
