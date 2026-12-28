export interface ComparisonRow {
  feature: string;
  tecnativa: string;
  linuxserver: string;
  wollomatic: string;
  elevenNotes: string;
  cetusguard: string;
  yorvogate: string;
  sockguard: string;
  planned?: boolean;
}

export const comparisonRows: ComparisonRow[] = [
  {
    feature: "Method + path filtering",
    tecnativa: "Yes",
    linuxserver: "Yes",
    wollomatic: "Yes (regex)",
    elevenNotes: "Read-only by default (opt-in containers-only mode)",
    cetusguard: "Yes (regex)",
    yorvogate: "Yes (endpoint groups on trusted listeners, per-endpoint rules per scope)",
    sockguard: "Yes",
  },
  {
    feature: "Granular container write ops",
    tecnativa: "Documented only (POST gate blocks them)",
    linuxserver: "Partial (ALLOW_* vars)",
    wollomatic: "Via regex",
    elevenNotes: "Start/stop only (opt-in containers-only mode)",
    cetusguard: "Via regex",
    yorvogate: "Yes (create rules; other container writes limited to the scope's own containers)",
    sockguard: "Yes",
  },
  {
    feature: "Request body inspection",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "Partial (bind-mount restrictions)",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate:
      "Yes (bodies decoded into the Docker Engine's own types, unknown fields refused, MemorySwap checked)",
    sockguard:
      "Yes (container, exec, image, build, volume, network, secret, config, service, swarm, node, plugin)",
  },
  {
    feature: "Query-string rule matching",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "Yes (regex over the sorted query, v1.2.0)",
    yorvogate: "Yes (per-endpoint query parameter allowlist, any other refused)",
    sockguard: "Yes (match.query per key, exact or * values)",
  },
  {
    feature: "Per-client policies",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "Partial (IP/hostname + labels)",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "Yes (scopes by token, client certificate or own socket, optional peer user)",
    sockguard: "Yes (CIDR + labels + cert selectors incl. SPKI + unix peer + header credentials)",
  },
  {
    feature: "Resource owner labels",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "Yes (per-scope owner label and name prefixes)",
    sockguard: "Yes (workload + control plane)",
  },
  {
    feature: "Remote TCP mTLS (listener)",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "Yes",
    yorvogate: "Yes (TLS 1.3, mTLS required off loopback unless plaintext is acknowledged)",
    sockguard: "Yes (TLS 1.3)",
  },
  {
    feature: "Remote daemon upstream (TLS)",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "Yes",
    yorvogate: "No (upstream must be a unix socket)",
    sockguard: "Yes (active/passive failover)",
  },
  {
    feature: "Read-side visibility / redaction",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes:
      "Partial (targets 7 risky GETs; the image-export pattern misses both real shapes; its image-inspect misfire, 11notes #12, was fixed in v2.1.6)",
    cetusguard: "No",
    yorvogate:
      "Partial (lists limited to the scope's own objects; info and version are allow-lists)",
    sockguard: "Yes (visibility + protected JSON redaction)",
  },
  {
    feature: "Structured access logs",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "Yes (JSON option)",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "Yes (JSON decisions with request ID)",
    sockguard: "Yes (request + trace correlation)",
  },
  {
    feature: "Dedicated audit log schema",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate:
      "Partial (versioned JSON log schema, machine-readable refusal codes with per-field problems, no separate audit log)",
    sockguard: "Yes (opt-in, JSON schema + reason codes)",
  },
  {
    feature: "Prometheus metrics",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "Yes (admin listener, loopback or unix socket)",
    sockguard: "Yes (opt-in, socket-proxy metrics)",
  },
  {
    feature: "Active upstream watchdog",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "Yes",
    elevenNotes: "Partial (checks Docker every 10 s and logs changes, v2.2.0)",
    cetusguard: "No",
    yorvogate: "Partial (readiness check pings Docker, at most once a second)",
    sockguard: "Yes (opt-in watchdog; /health answers by default)",
  },
  {
    feature: "Trace/log correlation",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "Partial (forwards traceparent to Docker, logs carry a request ID)",
    sockguard: "Yes (W3C traceparent)",
  },
  {
    feature: "YAML config",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "Yes",
    sockguard: "Yes",
  },
  {
    feature: "Tecnativa env compat",
    tecnativa: "N/A",
    linuxserver: "Yes",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "No",
    sockguard: "Yes",
  },
  {
    feature: "Rate limits / concurrency caps",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate:
      "Partial (per-scope in-flight request and connection limits, no rate limit over time)",
    sockguard: "Yes (per-profile token-bucket + global priority gate)",
  },
  {
    feature: "Rollout modes (enforce / warn / audit)",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "No (none documented at v0.5.3)",
    sockguard: "Yes (per-profile shadow + would_deny audit)",
  },
  {
    feature: "Operator approval of held requests",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate:
      "Yes (bounded scope policy, single-use approvals, Unix admin socket, signed webhook)",
    sockguard:
      "Yes (opt-in: hold rules, digest-bound single-use approvals, approve-and-remember rule suggestions, signed notify-only webhook, CLI)",
  },
  {
    feature: "Signed policy bundles",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate: "No (releases are cosign-signed, policy bundles are not documented)",
    sockguard: "Yes (cosign keyed + keyless, Rekor inclusion)",
  },
  {
    feature: "Container image trust",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate:
      "Partial (pull registry and platform allowlists, image load name checks, no signature verification documented)",
    sockguard: "Yes (cosign keyed + keyless, enforce / warn)",
  },
  {
    feature: "Podman native libpod API",
    tecnativa: "No",
    linuxserver: "Yes",
    wollomatic: "Via manual regex",
    elevenNotes: "No",
    cetusguard: "Yes",
    yorvogate: "No (not documented, certified for Docker Engine 29 only)",
    sockguard: "Yes (default-deny /libpod coverage incl. pod lifecycle)",
  },
  {
    feature: "Multiple main listeners",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "Yes (Unix + TCP)",
    cetusguard: "Yes",
    yorvogate: "Yes (trusted and scoped listeners, unix or TCP)",
    sockguard: "Yes (Unix and/or TCP, listener-scoped TLS + profiles)",
  },
  {
    feature: "Resource ceilings (memory / CPU / PIDs)",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No (creates are refused)",
    cetusguard: "No",
    yorvogate: "Partial (memory and PIDs on scoped listeners, no CPU cap)",
    sockguard: "Yes (opt-in: memory, CPU and PIDs on creates, updates and Swarm services)",
  },
  {
    feature: "Image pull platform allowlist",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No (rules match the path only)",
    elevenNotes: "No (pulls are refused)",
    cetusguard: "Yes (regex on the query)",
    yorvogate: "Yes (host platform plus a list, scoped listeners)",
    sockguard: "Yes (opt-in: allowed_platforms)",
  },
  {
    feature: "Container healthcheck",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "Partial (bundled binary, off by default)",
    elevenNotes: "Yes (checks its own socket, not Docker)",
    cetusguard: "No",
    yorvogate: "Partial (health endpoints on the admin listener)",
    sockguard: "Yes (built into the image, checks Docker through /health)",
  },
  {
    feature: "Hot-reload + admin API",
    tecnativa: "No",
    linuxserver: "No",
    wollomatic: "No",
    elevenNotes: "No",
    cetusguard: "No",
    yorvogate:
      "Partial (SIGHUP reload and scope rescan, monitoring and Unix-socket approvals on the admin listener)",
    sockguard: "Yes (opt-in, fsnotify/SIGHUP, validate endpoint, policy version)",
  },
];

// comparison-rows.ts is the single source of truth for every competitor claim
// the site makes. The /compare matrix and the landing-page teaser both show
// the same claims as a three-state icon instead of prose, so they derive their
// cells from those rows rather than restating them. They used to hardcode
// their own copies, which is how /compare came to say "partial" for wollomatic
// and CetusGuard path filtering while the row, the per-tool page it links to,
// and the README all said "Yes (regex)".

export type ComparisonCell = "yes" | "partial" | "no";

export type ComparisonTool =
  | "sockguard"
  | "tecnativa"
  | "linuxserver"
  | "wollomatic"
  | "elevenNotes"
  | "cetusguard"
  | "yorvogate";

// A row's cell is free text so it can carry the qualifier that makes the claim
// honest ("Yes (regex)", "Partial (bind-mount restrictions)", "Via manual
// regex"). Condensing it to an icon keeps only the verdict: a cell that opens
// with "Yes" is a yes, one that opens with "No" is a no, and everything else
// is a partial. The qualifier survives on the per-tool page and in the row
// itself, which is where a reader who wants it is going anyway.
export function toComparisonCell(value: string): ComparisonCell {
  if (/^yes\b/i.test(value)) {
    return "yes";
  }
  if (/^no\b/i.test(value)) {
    return "no";
  }
  return "partial";
}

// The per-tool pages compare things that aren't capabilities too ("YAML config",
// "Newer"), so a cell only gets a state when its own text says one. Anything
// else gets null and no icon.
export function cellState(value: string): ComparisonCell | null {
  if (/^(yes\b|full \()/i.test(value)) {
    return "yes";
  }
  if (/^(no\b|none\b)/i.test(value)) {
    return "no";
  }
  if (/^(partial\b|limited \(|read-only by default \()/i.test(value)) {
    return "partial";
  }
  return null;
}

export function comparisonCell(feature: string, tool: ComparisonTool): ComparisonCell {
  const row = comparisonRows.find((candidate) => candidate.feature === feature);
  if (!row) {
    // Unreachable while the feature names below match comparison-rows.ts;
    // page-data.test.mjs asserts every name resolves, so a renamed row fails
    // the test rather than quietly rendering an X on the live page.
    return "no";
  }
  return toComparisonCell(row[tool]);
}

// The /compare matrix axis. `row` names the comparison-rows.ts feature the
// column is derived from; `null` marks the two project-health columns, which
// are not policy claims and have no row.
export const MATRIX_FEATURES = [
  { key: "pathFilter", label: "Path filter", row: "Method + path filtering" },
  { key: "bodyInspect", label: "Body inspect", row: "Request body inspection" },
  { key: "perClient", label: "Per-client", row: "Per-client policies" },
  { key: "remoteMtls", label: "Remote mTLS", row: "Remote TCP mTLS (listener)" },
  { key: "signedBundles", label: "Signed bundles", row: "Signed policy bundles" },
  { key: "imageTrust", label: "Image trust", row: "Container image trust" },
  { key: "metrics", label: "Metrics", row: "Prometheus metrics" },
  { key: "podmanNative", label: "Podman native", row: "Podman native libpod API" },
  { key: "multipleListeners", label: "Multiple listeners", row: "Multiple main listeners" },
  { key: "maintained", label: "Maintained", row: null },
  { key: "openSource", label: "Open source", row: null },
] as const;

// Every tool in the matrix is currently maintained and open source, so these
// two columns are uniform. They stay explicit per tool rather than collapsing
// to a constant, because the day one of them stops being either is exactly
// when the column earns its place.
export const PROJECT_HEALTH: Record<
  ComparisonTool,
  Record<"maintained" | "openSource", ComparisonCell>
> = {
  sockguard: { maintained: "yes", openSource: "yes" },
  tecnativa: { maintained: "yes", openSource: "yes" },
  linuxserver: { maintained: "yes", openSource: "yes" },
  wollomatic: { maintained: "yes", openSource: "yes" },
  elevenNotes: { maintained: "yes", openSource: "yes" },
  cetusguard: { maintained: "yes", openSource: "yes" },
  yorvogate: { maintained: "yes", openSource: "yes" },
};

// The upstream version (or, for a project with no tagged release, the
// default-branch commit date) each competitor's claims above were checked
// against. Re-check at every release cut (DOC-10). Upstreams release between our
// cuts, so the checked date, not a promise of freshness, is what a reader gets.
//
// This is the one "versions checked" date the site shows. README.md carries
// the same line for the same check; page-data.test.mjs fails if the two stop
// agreeing, so bump this and the README together.
export const COMPETITOR_VERSIONS_CHECKED_AT = "2026-12-25";

export const COMPETITOR_VERSIONS: Record<Exclude<ComparisonTool, "sockguard">, string> = {
  tecnativa: "v0.6.0",
  linuxserver: "3.4.10-r0-ls110",
  wollomatic: "1.14.0",
  elevenNotes: "v2.2.0",
  cetusguard: "v1.2.1",
  yorvogate: "v0.5.3",
};

// The landing-page teaser: six rows, three rivals. `label` is the shorter
// wording the teaser uses; `row` is the comparison-rows.ts feature it means.
export const TEASER_FEATURES = [
  { label: "Method + path filtering", row: "Method + path filtering" },
  { label: "Request body inspection", row: "Request body inspection" },
  { label: "Per-client policies", row: "Per-client policies" },
  { label: "Remote TCP mTLS", row: "Remote TCP mTLS (listener)" },
  { label: "Signed policy bundles", row: "Signed policy bundles" },
  { label: "Prometheus metrics", row: "Prometheus metrics" },
] as const;
