#!/usr/bin/env node
// Benchmark regression gate for pull requests.
//
// Compares `go test -bench` output captured from the merge base ("base") and
// from the PR head ("head"). The workflow runs the two builds interleaved, so
// every benchmark has several samples on each side and machine drift lands on
// both. No benchstat and no npm packages: the standard benchmark line is all
// this needs to parse.
//
// A sample set regresses when
//   sec/op     head median > base median * 1.25 AND the fastest head sample
//              is slower than the slowest base sample (no overlap, so noise
//              between two runs of the same code can't fail a PR) AND at
//              least 50 ns more. Adding code anywhere can move a tiny function
//              to a different alignment, which slows every head sample by a
//              few ns, so interleaving can't cancel it.
//   allocs/op  head median > base median * 1.10 AND at least 1 more alloc
//   B/op       head median > base median * 1.25 AND at least 64 more bytes
// Benchmarks present on only one side are reported and never fail.
//
// The `perf-regression-accepted` PR label downgrades a failure to a warning.
// It is read from the event payload file GitHub writes, not from a shell
// expression, so label text never reaches a shell.

import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const ACCEPT_LABEL = "perf-regression-accepted";

export const RULES = {
  "ns/op": { ratio: 1.25, minAbs: 50, overlap: true },
  "allocs/op": { ratio: 1.1, minAbs: 1, overlap: false },
  "B/op": { ratio: 1.25, minAbs: 64, overlap: false },
};

const BENCH_LINE = /^(Benchmark\S*)\s+(\d+)\s+(.*)$/;

// Returns Map<benchmark name, Map<unit, number[]>>. The `-N` GOMAXPROCS
// suffix is dropped and a preceding `pkg:` header qualifies the name, so two
// packages can both have a BenchmarkFoo. Metric pairs after the iteration
// count are read generically, which keeps MB/s and custom ReportMetric units.
export function parseBench(text) {
  const out = new Map();
  let pkg = "";
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("pkg:")) {
      pkg = line.slice(4).trim();
      continue;
    }
    const m = BENCH_LINE.exec(line);
    if (!m) continue;
    const name = `${pkg ? `${pkg}.` : ""}${m[1].replace(/-\d+$/, "")}`;
    const fields = m[3].split(/\s+/);
    const metrics = new Map();
    for (let i = 0; i + 1 < fields.length; i += 2) {
      const value = Number(fields[i]);
      if (Number.isNaN(value)) break;
      metrics.set(fields[i + 1], value);
    }
    if (metrics.size === 0) continue;
    let entry = out.get(name);
    if (!entry) {
      entry = new Map();
      out.set(name, entry);
    }
    for (const [unit, value] of metrics) {
      if (!entry.has(unit)) entry.set(unit, []);
      entry.get(unit).push(value);
    }
  }
  return out;
}

export function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function regressed(unit, base, head) {
  const rule = RULES[unit];
  const baseMed = median(base);
  const headMed = median(head);
  if (!(headMed > baseMed * rule.ratio)) return false;
  if (headMed - baseMed < rule.minAbs) return false;
  if (rule.overlap && !(Math.min(...head) > Math.max(...base))) return false;
  return true;
}

export function compare(baseSet, headSet) {
  const rows = [];
  const names = [...new Set([...baseSet.keys(), ...headSet.keys()])].sort();
  for (const name of names) {
    const base = baseSet.get(name);
    const head = headSet.get(name);
    if (!base || !head) {
      rows.push({ name, verdict: base ? "base only" : "head only", regressions: [] });
      continue;
    }
    const metrics = {};
    const regressions = [];
    for (const unit of Object.keys(RULES)) {
      const b = base.get(unit);
      const h = head.get(unit);
      if (!b || !h) continue;
      const baseMed = median(b);
      const headMed = median(h);
      metrics[unit] = {
        base: baseMed,
        head: headMed,
        delta: baseMed === 0 ? (headMed === 0 ? 0 : Infinity) : (headMed - baseMed) / baseMed,
      };
      if (regressed(unit, b, h)) regressions.push(unit);
    }
    rows.push({ name, metrics, regressions, verdict: regressions.length ? "regression" : "ok" });
  }
  return rows;
}

function fmtNum(n) {
  if (n === undefined) return "-";
  return n >= 100 ? n.toFixed(0) : n.toFixed(2).replace(/\.?0+$/, "");
}

function fmtDelta(m) {
  if (!m) return "-";
  if (!Number.isFinite(m.delta)) return "new";
  const pct = m.delta * 100;
  return `${pct >= 0 ? "+" : ""}${pct.toFixed(1)}%`;
}

export function renderSummary(rows, { accepted = false } = {}) {
  const failed = rows.filter((r) => r.regressions.length > 0);
  const lines = ["### Benchmark gate", ""];
  if (failed.length > 0) {
    lines.push(
      accepted
        ? `**${failed.length} regression(s) accepted** through the \`${ACCEPT_LABEL}\` label.`
        : `**${failed.length} benchmark regression(s).** Fix them, or add the \`${ACCEPT_LABEL}\` label to accept them.`,
      "",
    );
  } else {
    lines.push("No benchmark regressions.", "");
  }
  lines.push(
    "| Benchmark | base ns/op | head ns/op | Δ ns/op | Δ B/op | Δ allocs/op | Verdict |",
    "|---|---:|---:|---:|---:|---:|---|",
  );
  for (const row of rows) {
    if (!row.metrics) {
      lines.push(`| ${row.name} | - | - | - | - | - | ${row.verdict} |`);
      continue;
    }
    const ns = row.metrics["ns/op"];
    const verdict = row.regressions.length ? `regression (${row.regressions.join(", ")})` : "ok";
    lines.push(
      `| ${row.name} | ${fmtNum(ns?.base)} | ${fmtNum(ns?.head)} | ${fmtDelta(ns)} | ${fmtDelta(row.metrics["B/op"])} | ${fmtDelta(row.metrics["allocs/op"])} | ${verdict} |`,
    );
  }
  lines.push("");
  return lines.join("\n");
}

export function hasAcceptLabel(event) {
  const labels = event?.pull_request?.labels;
  return Array.isArray(labels) && labels.some((l) => l?.name === ACCEPT_LABEL);
}

// Returns the process exit code and the text to print.
export function gate(baseText, headText, { accepted = false } = {}) {
  const rows = compare(parseBench(baseText), parseBench(headText));
  const failed = rows.filter((r) => r.regressions.length > 0);
  const summary = renderSummary(rows, { accepted });
  let code = 0;
  const annotations = [];
  if (failed.length > 0) {
    for (const row of failed) {
      annotations.push(`${row.name}: ${row.regressions.join(", ")}`);
    }
    code = accepted ? 0 : 1;
  }
  return { code, summary, failed, annotations };
}

function readOptional(path) {
  try {
    return readFileSync(path, "utf8");
  } catch (err) {
    if (err.code === "ENOENT") return "";
    throw err;
  }
}

function main(argv) {
  const args = new Map();
  for (let i = 0; i < argv.length; i += 2) args.set(argv[i], argv[i + 1]);
  const basePath = args.get("--base");
  const headPath = args.get("--head");
  if (!basePath || !headPath) {
    console.error("usage: bench-gate.mjs --base <file> --head <file> [--event <payload.json>]");
    return 2;
  }
  const eventPath = args.get("--event") ?? process.env.GITHUB_EVENT_PATH;
  let accepted = false;
  if (eventPath) {
    const raw = readOptional(eventPath);
    if (raw) accepted = hasAcceptLabel(JSON.parse(raw));
  }
  const baseText = readFileSync(basePath, "utf8");
  const headText = readFileSync(headPath, "utf8");
  if (parseBench(headText).size === 0) {
    console.error(
      "::error::no benchmark results in the head output; the gate has nothing to compare",
    );
    return 1;
  }
  const { code, summary, failed, annotations } = gate(baseText, headText, { accepted });
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
  for (const note of annotations) {
    console.log(`${accepted ? "::warning::" : "::error::"}benchmark regression ${note}`);
  }
  if (failed.length > 0 && accepted) {
    console.log(
      `::warning::${failed.length} benchmark regression(s) accepted by the ${ACCEPT_LABEL} label`,
    );
  }
  return code;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(main(process.argv.slice(2)));
}
