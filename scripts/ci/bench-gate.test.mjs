import assert from "node:assert/strict";
import { test } from "node:test";

import { ACCEPT_LABEL, compare, gate, hasAcceptLabel, median, parseBench } from "./bench-gate.mjs";

function out(pkg, rows) {
  const lines = ["goos: linux", "goarch: amd64", `pkg: ${pkg}`, "cpu: test"];
  for (const [name, ns, b, a] of rows) {
    lines.push(`${name}-8   \t  1000\t  ${ns} ns/op\t  ${b} B/op\t  ${a} allocs/op`);
  }
  lines.push("PASS");
  return lines.join("\n");
}

function samples(name, nsList, b = 100, a = 2) {
  return nsList.map((ns) => out("example/pkg", [[name, ns, b, a]])).join("\n");
}

test("parses names, GOMAXPROCS suffixes and extra metrics", () => {
  const text = [
    "pkg: example/pkg",
    "BenchmarkFoo-16   1000   1234.5 ns/op   64 B/op   2 allocs/op",
    "BenchmarkBar/sub_case-4   50   99 ns/op   12.5 MB/s   7 hits/op",
    "BenchmarkPlain   10   5 ns/op",
    "ok  example/pkg 1.2s",
  ].join("\n");
  const parsed = parseBench(text);
  assert.deepEqual(
    [...parsed.keys()],
    ["example/pkg.BenchmarkFoo", "example/pkg.BenchmarkBar/sub_case", "example/pkg.BenchmarkPlain"],
  );
  assert.deepEqual(parsed.get("example/pkg.BenchmarkFoo").get("ns/op"), [1234.5]);
  assert.deepEqual(parsed.get("example/pkg.BenchmarkFoo").get("allocs/op"), [2]);
  assert.deepEqual(parsed.get("example/pkg.BenchmarkBar/sub_case").get("MB/s"), [12.5]);
  assert.deepEqual(parsed.get("example/pkg.BenchmarkBar/sub_case").get("hits/op"), [7]);
});

test("collects repeated samples and takes the median", () => {
  const parsed = parseBench(samples("BenchmarkFoo", [10, 30, 20]));
  assert.deepEqual(parsed.get("example/pkg.BenchmarkFoo").get("ns/op"), [10, 30, 20]);
  assert.equal(median([10, 30, 20]), 20);
  assert.equal(median([1, 2, 3, 4]), 2.5);
});

test("a clear regression fails", () => {
  const base = samples("BenchmarkFoo", [100, 101, 99, 102, 100, 98]);
  const head = samples("BenchmarkFoo", [200, 205, 198, 210, 202, 199]);
  const result = gate(base, head);
  assert.equal(result.code, 1);
  assert.match(result.summary, /regression \(ns\/op\)/);
  assert.deepEqual(result.annotations, ["example/pkg.BenchmarkFoo: ns/op"]);
});

test("noisy overlapping samples pass even with a large median shift", () => {
  const base = samples("BenchmarkFoo", [100, 100, 100, 100, 100, 220]);
  const head = samples("BenchmarkFoo", [90, 140, 150, 150, 150, 160]);
  const row = compare(parseBench(base), parseBench(head))[0];
  assert.ok(row.metrics["ns/op"].delta > 0.25);
  assert.equal(gate(base, head).code, 0);
});

test("a 20% sec/op slowdown stays under the threshold", () => {
  const base = samples("BenchmarkFoo", [100, 100, 100]);
  const head = samples("BenchmarkFoo", [120, 120, 120]);
  assert.equal(gate(base, head).code, 0);
});

test("a shift under 50 ns passes, and a larger one on the same benchmark fails", () => {
  const base = samples("BenchmarkFoo", [57, 57, 58]);
  assert.equal(gate(base, samples("BenchmarkFoo", [86, 86, 87])).code, 0);
  assert.equal(gate(base, samples("BenchmarkFoo", [110, 110, 111])).code, 1);
});

test("an allocs increase fails", () => {
  const base = samples("BenchmarkFoo", [100, 100, 100], 100, 10);
  const head = samples("BenchmarkFoo", [100, 100, 100], 100, 12);
  const result = gate(base, head);
  assert.equal(result.code, 1);
  assert.match(result.summary, /regression \(allocs\/op\)/);
});

test("a single extra alloc under the percent threshold passes, and tiny absolute growth passes", () => {
  assert.equal(
    gate(samples("BenchmarkFoo", [100], 100, 20), samples("BenchmarkFoo", [100], 100, 21)).code,
    0,
  );
  assert.equal(
    gate(samples("BenchmarkFoo", [100], 10, 0), samples("BenchmarkFoo", [100], 50, 0)).code,
    0,
  );
});

test("a B/op increase past 25% and 64 bytes fails", () => {
  const result = gate(
    samples("BenchmarkFoo", [100], 1000, 2),
    samples("BenchmarkFoo", [100], 1400, 2),
  );
  assert.equal(result.code, 1);
  assert.match(result.summary, /regression \(B\/op\)/);
});

test("benchmarks on only one side are reported and never fail", () => {
  const base = samples("BenchmarkOld", [100, 100]);
  const head = samples("BenchmarkNew", [9000, 9000]);
  const result = gate(base, head);
  assert.equal(result.code, 0);
  assert.match(result.summary, /BenchmarkOld \|.*\| base only \|/);
  assert.match(result.summary, /BenchmarkNew \|.*\| head only \|/);
});

test("the accept label turns a failure into a warning that the summary still shows", () => {
  const base = samples("BenchmarkFoo", [100, 100, 100]);
  const head = samples("BenchmarkFoo", [300, 300, 300]);
  const result = gate(base, head, { accepted: true });
  assert.equal(result.code, 0);
  assert.match(result.summary, /1 regression\(s\) accepted/);
  assert.match(result.summary, /regression \(ns\/op\)/);
});

test("reads the label from the event payload", () => {
  assert.equal(
    hasAcceptLabel({ pull_request: { labels: [{ name: "bug" }, { name: ACCEPT_LABEL }] } }),
    true,
  );
  assert.equal(hasAcceptLabel({ pull_request: { labels: [{ name: "bug" }] } }), false);
  assert.equal(hasAcceptLabel({}), false);
});
