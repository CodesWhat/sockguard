import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { SITE_CONFIG } from "../lib/site-config.ts";
import { roadmap } from "../lib/site-content.ts";
import {
  COMPETITOR_VERSIONS,
  COMPETITOR_VERSIONS_CHECKED_AT,
  cellState,
  comparisonCell,
  comparisonRows,
  MATRIX_FEATURES,
  TEASER_FEATURES,
  toComparisonCell,
} from "./data/comparison-rows.ts";
import { faqItems } from "./data/faq.ts";
import { features } from "./data/features.ts";
import { TERMINAL } from "./data/terminal.ts";

test("website features live in extracted data modules", () => {
  assert.equal(features.length, 19);
  assert.deepEqual(
    features.map((feature) => feature.title),
    [
      "Default-Deny Posture",
      "Request Body Inspection",
      "mTLS for Remote TCP",
      "Owner Label Isolation",
      "Client ACL Primitives",
      "Granular Control",
      "Structured Access Logging",
      "Operator Observability",
      "YAML Configuration",
      "Tecnativa Compatible",
      "Minimal Attack Surface",
      "Signed Policy Bundles",
      "Container Image Trust",
      "Visibility-Controlled Reads",
      "Named Client Profiles",
      "Rate Limits & Concurrency Caps",
      "Per-Profile Rollout Modes",
      "Hot-Reload + Admin API",
      "Remote Upstreams & Failover",
    ],
  );
  assert.deepEqual([...new Set(features.map((feature) => feature.category))].sort(), [
    "control",
    "operations",
    "security",
  ]);
});

test("website comparison rows live in extracted data modules", () => {
  assert.equal(comparisonRows.length, 27);

  const requestBodyRow = comparisonRows.find((row) => row.feature === "Request body inspection");
  assert.ok(requestBodyRow);
  assert.equal(
    requestBodyRow.sockguard,
    "Yes (container, exec, image, build, volume, network, secret, config, service, swarm, node, plugin)",
  );
  assert.notEqual(requestBodyRow.planned, true);
  assert.equal(requestBodyRow.wollomatic, "Partial (bind-mount restrictions)");

  const perClientRow = comparisonRows.find((row) => row.feature === "Per-client policies");
  assert.ok(perClientRow);
  assert.equal(
    perClientRow.sockguard,
    "Yes (CIDR + labels + cert selectors incl. SPKI + unix peer + header credentials)",
  );
  assert.equal(perClientRow.wollomatic, "Partial (IP/hostname + labels)");

  assert.ok(comparisonRows.find((row) => row.feature === "Resource owner labels"));
  assert.ok(comparisonRows.find((row) => row.feature === "Remote TCP mTLS (listener)"));
  assert.ok(comparisonRows.find((row) => row.feature === "Remote daemon upstream (TLS)"));
  assert.ok(comparisonRows.find((row) => row.feature === "Read-side visibility / redaction"));
  assert.ok(comparisonRows.find((row) => row.feature === "Structured access logs"));
  assert.ok(comparisonRows.find((row) => row.feature === "Dedicated audit log schema"));
  assert.ok(comparisonRows.find((row) => row.feature === "Prometheus metrics"));
  assert.ok(comparisonRows.find((row) => row.feature === "Active upstream watchdog"));
  assert.ok(comparisonRows.find((row) => row.feature === "Trace/log correlation"));
  assert.ok(comparisonRows.find((row) => row.feature === "Rate limits / concurrency caps"));
  assert.ok(comparisonRows.find((row) => row.feature === "Rollout modes (enforce / warn / audit)"));
  assert.ok(comparisonRows.find((row) => row.feature === "Signed policy bundles"));
  assert.ok(comparisonRows.find((row) => row.feature === "Container image trust"));

  const podmanRow = comparisonRows.find((row) => row.feature === "Podman native libpod API");
  assert.ok(podmanRow);
  assert.equal(podmanRow.linuxserver, "Yes");
  assert.equal(podmanRow.cetusguard, "Yes");
  assert.equal(podmanRow.sockguard, "Yes (default-deny /libpod coverage incl. pod lifecycle)");
  assert.notEqual(podmanRow.planned, true);

  const listenerRow = comparisonRows.find((row) => row.feature === "Multiple main listeners");
  assert.ok(listenerRow);
  assert.equal(listenerRow.cetusguard, "Yes");
  assert.equal(listenerRow.sockguard, "Yes (Unix and/or TCP, listener-scoped TLS + profiles)");
  assert.notEqual(listenerRow.planned, true);

  assert.ok(comparisonRows.find((row) => row.feature === "Hot-reload + admin API"));

  assert.equal(comparisonRows.at(-1)?.feature, "Hot-reload + admin API");
});

test("the previous stable releases remain in the roadmap", () => {
  const v245 = roadmap.find((milestone) => milestone.version === "v2.4.5");
  assert.equal(v245?.status, "released");
  assert.ok(v245.items.some((item) => item.includes("sign prefix")));
  const v246 = roadmap.find((milestone) => milestone.version === "v2.4.6");
  assert.equal(v246?.status, "released");
  assert.ok(v246.items.some((item) => item.includes("zstd")));
  const v247 = roadmap.find((milestone) => milestone.version === "v2.4.7");
  assert.equal(v247?.status, "released");
  assert.ok(v247.items.some((item) => item.includes("OpenTelemetry")));
  assert.ok(v247.items.some((item) => item.includes("1.27.4")));
  const v248 = roadmap.find((milestone) => milestone.version === "v2.4.8");
  assert.equal(v248?.status, "released");
  assert.ok(v248.items.some((item) => item.includes("Buildx")));
  const v249 = roadmap.find((milestone) => milestone.version === "v2.4.9");
  assert.equal(v249?.status, "released");
  assert.ok(v249.items.some((item) => item.includes("manifest")));
  assert.ok(v249.items.some((item) => item.includes("volume rename")));
  assert.equal(roadmap.find((milestone) => milestone.version === "v3.0.0")?.status, "released");
});

test("opt-in Sockguard capabilities are labelled opt-in", () => {
  // Metrics, the audit stream, the upstream watchdog and hot reload all
  // default to disabled (app/internal/config/config.go Defaults()), so an
  // unqualified "Yes" reads as a shipped default that isn't one.
  for (const feature of [
    "Dedicated audit log schema",
    "Prometheus metrics",
    "Active upstream watchdog",
    "Resource ceilings (memory / CPU / PIDs)",
    "Image pull platform allowlist",
    "Hot-reload + admin API",
  ]) {
    const row = comparisonRows.find((candidate) => candidate.feature === feature);
    assert.ok(row, `${feature} row must exist`);
    assert.match(row.sockguard, /opt-in/, `${feature} must name itself opt-in`);
  }

  // Real Tecnativa's shipped haproxy.cfg denies every non-GET request before
  // the ALLOW_* rules ever run (docs/content/docs/migration.mdx), so its
  // ALLOW_* vars are documented but dead in the config they ship. LinuxServer's
  // own README says the opposite for its ALLOW_* vars ("these options work
  // even when POST=0"), so only the Tecnativa cell carries the caveat.
  const granular = comparisonRows.find((row) => row.feature === "Granular container write ops");
  assert.ok(granular);
  assert.equal(granular.tecnativa, "Documented only (POST gate blocks them)");
  assert.equal(granular.linuxserver, "Partial (ALLOW_* vars)");
});

test("compare surfaces derive their cells from the comparison rows", () => {
  // /compare and the landing-page teaser render icons, not prose, so they
  // condense these rows rather than restating them. Every feature name they
  // reference must resolve, or comparisonCell() silently renders an X.
  const featureNames = new Set(comparisonRows.map((row) => row.feature));
  for (const feature of MATRIX_FEATURES) {
    if (feature.row === null) {
      continue;
    }
    assert.ok(featureNames.has(feature.row), `matrix column ${feature.key} names a missing row`);
  }
  for (const feature of TEASER_FEATURES) {
    assert.ok(featureNames.has(feature.row), `teaser row ${feature.label} names a missing row`);
  }

  assert.equal(toComparisonCell("Yes (regex)"), "yes");
  assert.equal(toComparisonCell("No (blocked by default)"), "no");
  assert.equal(toComparisonCell("Read-only by default (opt-in containers-only mode)"), "partial");
  assert.equal(toComparisonCell("Via manual regex"), "partial");

  // The drift this derivation exists to prevent: /compare showed wollomatic
  // and CetusGuard as partial on path filtering while the row, the per-tool
  // page it links to, and README.md all said "Yes (regex)".
  assert.equal(comparisonCell("Method + path filtering", "wollomatic"), "yes");
  assert.equal(comparisonCell("Method + path filtering", "cetusguard"), "yes");
  assert.equal(comparisonCell("Method + path filtering", "elevenNotes"), "partial");
  assert.equal(comparisonCell("Request body inspection", "wollomatic"), "partial");
  assert.equal(comparisonCell("Podman native libpod API", "wollomatic"), "partial");
});

test("route pages and the compare matrix agree on Sockguard's column", () => {
  // Each per-competitor page states Sockguard's side of every row in prose,
  // and /compare derives an icon for the same feature from comparison-rows.
  // When the page names a capability outright and the matrix derives a
  // partial, one page contradicts the page it links to. That is how
  // "Per-client policies" drifted: the row's Sockguard cell opened with
  // "CIDR + labels ..." rather than "Yes", so toComparisonCell() read it as
  // a partial while every route page called it Full.
  const dir = new URL("../lib/comparison-route-data/", import.meta.url);
  const routeFiles = readdirSync(dir).filter((name) => name.endsWith(".tsx"));
  assert.ok(routeFiles.length >= 5, "expected one route data module per competitor");

  const featureNames = new Set(comparisonRows.map((row) => row.feature));
  let checked = 0;
  for (const name of routeFiles) {
    const source = readFileSync(new URL(name, dir), "utf8");
    const table = source.match(/comparisonTable:\s*`([\s\S]*?)`/);
    assert.ok(table, `${name} carries no comparisonTable`);
    for (const line of table[1].split("\n")) {
      const [feature, , sockguard] = line.trim().split("|");
      if (!feature || !sockguard || !featureNames.has(feature)) {
        continue;
      }
      // The page hedges on this row too, so a partial icon is honest.
      if (/^(no|partial)\b/i.test(sockguard)) {
        continue;
      }
      checked += 1;
      assert.equal(
        comparisonCell(feature, "sockguard"),
        "yes",
        `${name} calls Sockguard's "${feature}" ${sockguard}, but /compare derives a partial`,
      );
    }
  }
  assert.ok(checked > 20, `expected substantial overlap with the rows, checked ${checked}`);
  assert.equal(comparisonCell("Per-client policies", "sockguard"), "yes");
});

test("the YorvoGate page and matrix describe the same approval support", () => {
  const feature = "Operator approval of held requests";
  const row = comparisonRows.find((entry) => entry.feature === feature);
  assert.ok(row);
  assert.equal(comparisonCell(feature, "yorvogate"), "yes");
  const source = readFileSync(
    new URL("../lib/comparison-route-data/yorvogate.tsx", import.meta.url),
    "utf8",
  );
  const cells = source
    .split("\n")
    .find((line) => line.startsWith(`${feature}|`))
    ?.split("|");
  assert.deepEqual(cells, [feature, row.yorvogate, row.sockguard, "tie"]);
});

test("the versions-checked line is the same on the site and in the README", () => {
  // WEB-6: the site said 2026-09-05 while README.md said 2026-10-02. The site
  // constant is the one date the compare pages show, so the README line must
  // carry the same date and the same competitor versions.
  const readme = readFileSync(new URL("../../../README.md", import.meta.url), "utf8");
  const line = readme.split("\n").find((candidate) => candidate.includes("Versions checked"));
  assert.ok(line, "README.md must carry a Versions checked line");
  assert.ok(
    line.includes(`Versions checked ${COMPETITOR_VERSIONS_CHECKED_AT}:`),
    `README date differs from COMPETITOR_VERSIONS_CHECKED_AT (${COMPETITOR_VERSIONS_CHECKED_AT})`,
  );
  for (const [tool, version] of Object.entries(COMPETITOR_VERSIONS)) {
    assert.ok(line.includes(` ${version}`), `README line is missing ${tool} ${version}`);
  }
});

test("the README comparison table carries the same rows and cells as the site", () => {
  // The README table and comparison-rows.ts drifted twice: rows added to one
  // surface only, and the same row labelled differently on each. The site data
  // is the source, so the README must list every row, in order, with the same
  // label and the same cell text. Only the presentation differs: README shows
  // a leading Yes/No as a glyph and may link or code-format words.
  const readme = readFileSync(new URL("../../../README.md", import.meta.url), "utf8");
  const normalize = (cell) =>
    cell
      .trim()
      .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
      .replaceAll("`", "")
      .replace(/^✅/, "Yes")
      .replace(/^❌/, "No");
  const lines = readme.split("\n");
  const header = lines.findIndex((line) => line.startsWith("| Feature | Tecnativa |"));
  assert.ok(header >= 0, "README.md must carry the comparison table");
  const readmeRows = [];
  for (let i = header + 2; i < lines.length && lines[i].startsWith("|"); i += 1) {
    readmeRows.push(
      lines[i]
        .replace(/^\|\s*|\s*\|$/g, "")
        .split(/ \| /)
        .map(normalize),
    );
  }
  assert.deepEqual(
    readmeRows.map((cells) => cells[0]),
    comparisonRows.map((row) => row.feature),
    "README rows must match comparison-rows.ts in label and order",
  );
  for (const [index, row] of comparisonRows.entries()) {
    assert.deepEqual(
      readmeRows[index],
      [
        row.feature,
        row.tecnativa,
        row.linuxserver,
        row.wollomatic,
        row.elevenNotes,
        row.cetusguard,
        row.yorvogate,
        row.sockguard,
      ],
      `README row "${row.feature}" differs from comparison-rows.ts`,
    );
  }
});

test("each compare page names itself an alternative in its title, H1 and lead", () => {
  const dir = new URL("../lib/comparison-route-data/", import.meta.url);
  const routeFiles = readdirSync(dir).filter((name) => name.endsWith(".tsx"));
  assert.equal(routeFiles.length, 6);
  for (const name of routeFiles) {
    const source = readFileSync(new URL(name, dir), "utf8");
    assert.match(source, /metadataTitle: "[^"]*alternative/, `${name} title`);
    assert.match(source, /heroTitle: "[^"]*alternative/, `${name} H1`);
    assert.match(
      source,
      /heroDescription: \(\s*(?:<>\s*)?<p>(?:(?!<\/p>)[\s\S])*?alternative[\s\S]*?<\/p>/,
      `${name} lead`,
    );
    const head = source.slice(source.indexOf("metadataTitle"), source.indexOf("migrationTitle"));
    assert.ok(!head.includes("\u2014"), `${name} title, description or lead has an em dash`);
  }
});

test("roadmap data is valid and matches expected milestones", () => {
  assert.ok(roadmap.length > 0, "roadmap must be non-empty");

  const releasedMilestones = roadmap.filter((m) => m.status === "released");
  assert.ok(releasedMilestones.length > 0, "must have at least one released milestone");
  const latestReleased = releasedMilestones[releasedMilestones.length - 1];
  assert.equal(latestReleased.version, `v${SITE_CONFIG.version}`);
  assert.equal(latestReleased.status, "released");

  // Must retain the previous stable milestones.
  const v150 = roadmap.find((m) => m.version === "v1.5.0");
  assert.ok(v150, "roadmap must include a v1.5.0 milestone");
  assert.equal(v150.status, "released", "v1.5.0 must be released");

  const v151 = roadmap.find((m) => m.version === "v1.5.1");
  assert.ok(v151, "roadmap must include a v1.5.1 milestone");
  assert.equal(v151.status, "released", "v1.5.1 must be released");

  const v152 = roadmap.find((m) => m.version === "v1.5.2");
  assert.ok(v152, "roadmap must include a v1.5.2 milestone");
  assert.equal(v152.status, "released", "v1.5.2 must be released");

  const nextMilestones = roadmap.filter((m) => m.status === "next");
  assert.equal(nextMilestones.length, 0, "roadmap must have no next milestone after v2.3.0 ships");

  const v230 = roadmap.find((m) => m.version === "v2.3.0");
  assert.ok(v230, "roadmap must carry the BuildKit frontend mediation work as v2.3.0");
  assert.equal(v230.status, "released", "v2.3.0 must be released");
  assert.ok(
    v230.items.every((item) => !item.includes("#185")),
    "v2.3.0 must not present closed issue #185 as the owner of planned work",
  );

  const v210 = roadmap.find((m) => m.version === "v2.1.0");
  assert.ok(v210, "roadmap must include a v2.1.0 milestone");
  assert.ok(
    v210.items.some((item) => item.includes("404") && item.includes("403") && item.includes("502")),
    "v2.1.0 must describe the fail-closed owner-isolation status codes",
  );

  const v220 = roadmap.find((m) => m.version === "v2.2.0");
  assert.ok(v220, "v2.2.0 must exist in roadmap");
  assert.ok(
    v220.items.some((item) => item.includes("allowed_bind_mounts")),
    "v2.2.0 must describe the volume-driver bind-mount containment",
  );

  // Every milestone must have a non-empty items array
  for (const milestone of roadmap) {
    assert.ok(
      Array.isArray(milestone.items) && milestone.items.length > 0,
      `milestone ${milestone.version} must have non-empty items array`,
    );
  }
});

test("CLI demo keeps release-specific provenance explicitly illustrative", () => {
  assert.deepEqual(SITE_CONFIG.cliDemo, {
    commit: "<sha>",
    built: "<rfc3339>",
    goVersion: readFileSync(new URL("../../../go.mod", import.meta.url), "utf8").match(
      /^toolchain (go\S+)$/m,
    )[1],
    logTime: "<rfc3339>",
  });
});

test("recorded terminal build metadata agrees with its startup output", () => {
  const audit = TERMINAL.scenes.find((scene) => scene.id === "audit");
  const output = audit.events.filter((event) => event.k === "out").map((event) => event.s);
  const startup = output.find((line) => line.includes("(commit "));
  assert.ok(
    startup.startsWith(
      `  sockguard ${TERMINAL.version}  (commit ${TERMINAL.commit}, built ${TERMINAL.built}T`,
    ),
    startup,
  );
  assert.ok(TERMINAL.date >= TERMINAL.built, "recorded before the binary was built");
  const started = output.find((line) => line.includes('"msg":"sockguard started"'));
  assert.equal(JSON.parse(started).version, TERMINAL.version);
});

test("recorded terminal shows the real logo and nothing local", () => {
  const events = TERMINAL.scenes.flatMap((scene) => scene.events);
  const art = events.filter((event) => event.k === "art");
  assert.equal(art.length, 1);
  const svg = readFileSync(new URL(`../../public${art[0].src}`, import.meta.url), "utf8");
  assert.ok(svg.includes(`viewBox="0 0 ${art[0].cols} ${art[0].rows * 2}"`));

  for (const event of events) {
    assert.doesNotMatch(event.s ?? "", /[░▒▓]/u, "fallback art is left in the recording");
    if (event.runs) assert.equal(event.runs.map((run) => run.t).join(""), event.s);
  }

  const data = JSON.stringify(TERMINAL);
  assert.doesNotMatch(data, /\/Users\/|\/home\/|\/var\/folders\/|\.local\b/u);
});

test("faqItems data is valid", () => {
  assert.ok(Array.isArray(faqItems), "faqItems must be an array");
  assert.ok(faqItems.length >= 5, "faqItems must have at least 5 items");

  for (const item of faqItems) {
    assert.ok(
      typeof item.question === "string" && item.question.length > 0,
      "each faq item must have a non-empty question",
    );
    assert.ok(
      typeof item.answer === "string" && item.answer.length > 0,
      "each faq item must have a non-empty answer",
    );
  }
});

test("the hero stat snapshot is dated and the hero renders that date", async () => {
  const { PROOF_SNAPSHOT } = await import("./data/proof.ts");
  assert.match(PROOF_SNAPSHOT.checkedAt, /^\d{4}-\d{2}-\d{2}$/u);
  assert.ok(!Number.isNaN(Date.parse(PROOF_SNAPSHOT.checkedAt)));
  const hero = readFileSync(new URL("../components/hero.tsx", import.meta.url), "utf8");
  assert.match(hero, /PROOF_SNAPSHOT\.checkedAt/u);
});

test("the home title names the category", () => {
  assert.match(SITE_CONFIG.title, /Docker socket proxy/u);
});

test("theme provider follows the system preference until a stored choice exists", () => {
  const provider = readFileSync(
    new URL("../components/theme-provider.tsx", import.meta.url),
    "utf8",
  );
  assert.match(provider, /defaultTheme="system"/u);
  assert.match(provider, /enableSystem/u);
  // next-themes stores the choice under its default "theme" key. An override
  // here would silently drop returning visitors' saved choice.
  assert.doesNotMatch(provider, /storageKey/u);
  const layout = readFileSync(new URL("./layout.tsx", import.meta.url), "utf8");
  assert.match(layout, /suppressHydrationWarning/u);
});

test("the codeswhat.com backlink is in the site footers, the README and the hero install CTA", () => {
  const LINE = "small, sharp tools from one developer and a lot of agents";
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  for (const path of ["../components/footer.tsx", "../../../docs/src/components/footer.tsx"]) {
    const source = read(path);
    assert.ok(
      source.includes('"https://codeswhat.com"'),
      `${path} must define the codeswhat.com URL`,
    );
    assert.ok(source.includes("href={CODESWHAT_SITE}"), `${path} must link CODESWHAT_SITE`);
    assert.ok(source.includes(LINE), `${path} must carry the backlink text`);
  }
  assert.ok(read("../../../README.md").includes(`[${LINE}](https://codeswhat.com)`));

  // The hero install CTA targets the get-started section, which must exist.
  assert.ok(read("../components/hero.tsx").includes('href="#get-started"'));
  assert.ok(read("./page.tsx").includes('id="get-started"'));
});

test("per-tool page cells only get a state when their text says one", () => {
  assert.equal(cellState("Yes (regex)"), "yes");
  assert.equal(cellState("Full (visibility rules + JSON field redaction)"), "yes");
  assert.equal(cellState("Partial (bind mounts only)"), "partial");
  assert.equal(cellState("Limited (blocks writes by default)"), "partial");
  assert.equal(cellState("Read-only by default (opt-in containers-only mode)"), "partial");
  assert.equal(cellState("No"), "no");
  assert.equal(cellState("No (upstream must be a unix socket)"), "no");
  for (const value of ["YAML config", "Full YAML config", "Newer", "Growing", "Configurable"]) {
    assert.equal(cellState(value), null, value);
  }
});

test("every migration guide link names a heading on the migration page", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  const headings = read("../../../docs/content/docs/migration.mdx")
    .split("\n")
    .filter((line) => line.startsWith("## "))
    .map((line) =>
      line
        .slice(3)
        .toLowerCase()
        .replace(/[^\p{L}\p{N} _-]/gu, "")
        .replaceAll(" ", "-"),
    );
  const dir = new URL("../lib/comparison-route-data/", import.meta.url);
  let linked = 0;
  for (const name of readdirSync(dir).filter((file) => file.endsWith(".tsx"))) {
    const anchor = readFileSync(new URL(name, dir), "utf8").match(
      /migrationGuide: "([^"]+)"/u,
    )?.[1];
    if (!anchor) continue;
    assert.ok(headings.includes(anchor), `${name} links to a missing heading: ${anchor}`);
    linked += 1;
  }
  assert.equal(linked, 5);
});

test("the home comparison says how the tools differ and when they were checked", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  assert.ok(
    read("./page.tsx").includes(
      'sub="How Sockguard differs from Tecnativa, CetusGuard and wollomatic."',
    ),
  );
  assert.ok(read("../components/compare-section.tsx").includes("<VersionsChecked />"));
});
