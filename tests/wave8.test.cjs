"use strict";
// Wave 8: exact cascade-isolation margins, degenerate graph endpoints,
// anti-parallel min-cut regression proof, dry-run accessibility and the
// hardened browser-audit comparisons.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("path");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(ROOT, rel), "utf8");
const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(read("js/policy-engine.js"), ctx);
globalThis.BlastPolicy = ctx.window.BlastPolicy;
globalThis.BlastTelemetry = require("../js/telemetry.js");
const R = require("../js/remediate-lab.js");

const html = read("index.html");
const css = read("styles.css");
const appJs = read("js/app.js");
const uiJs = read("js/remediate-ui.js");
const auditJs = read("blast-radius-audit.mjs");

function graph(nodes, edges, origin = "o") {
  return { origin, nodes: nodes.map(id => typeof id === "string" ? { id } : id), edges };
}

function reaches(g, cutKeys) {
  const cut = new Set(cutKeys);
  const adj = new Map(g.nodes.map(n => [n.id, []]));
  for (const e of R.edgesOf(g)) if (!cut.has(e.key)) adj.get(e.a).push(e.b);
  const seen = new Set([g.origin]);
  const q = [g.origin];
  for (let i = 0; i < q.length; i++) {
    for (const b of adj.get(q[i]) || []) {
      if (!seen.has(b)) { seen.add(b); q.push(b); }
    }
  }
  return seen;
}

/* --------------------------- cascade margins ---------------------------- */

test("W8 01: cascadeMargins reports exact single-edge and redundant crowns", () => {
  const g = graph([
    "o", "a", "b", "c",
    { id: "x", crown: true }, { id: "y", crown: true }
  ], [
    { a: "o", b: "a", cuts: [] }, { a: "a", b: "x", cuts: [] },
    { a: "o", b: "b", cuts: [] }, { a: "o", b: "c", cuts: [] },
    { a: "b", b: "y", cuts: [] }, { a: "c", b: "y", cuts: [] }
  ]);
  const margins = R.cascadeMargins(g, "baseline");
  const x = margins.find(m => m.id === "x");
  const y = margins.find(m => m.id === "y");
  assert.equal(x.exposed, true);
  assert.equal(x.isolationCost, 1);
  assert.equal(x.redundancy, "single-edge");
  assert.deepEqual(x.cutEdges, ["o->a"]);
  assert.equal(y.exposed, true);
  assert.equal(y.isolationCost, 2);
  assert.equal(y.redundancy, "2-edge");
  assert.equal(y.cutEdges.length, 2);
  for (const key of y.cutEdges) assert.ok(!reaches(g, y.cutEdges).has("y"), `cut set including ${key} must isolate y`);
});

test("W8 02: cascadeMargins respects pre-severed guardrail edges", () => {
  const g = graph([
    "o", "a",
    { id: "x", crown: true }, { id: "y", crown: true }
  ], [
    { a: "o", b: "a", cuts: ["canary-5"] }, { a: "a", b: "x", cuts: [] },
    { a: "o", b: "y", cuts: ["iam-boundary"] }
  ]);
  const margins = R.cascadeMargins(g, "canary-5");
  assert.equal(margins.find(m => m.id === "x").exposed, false);
  assert.equal(margins.find(m => m.id === "x").isolationCost, 0);
  assert.equal(margins.find(m => m.id === "y").isolationCost, 1);
});

test("W8 03: metrics and briefs carry cascade margins without breaking integrity", () => {
  const cmp = R.compare("iam-wildcard");
  for (const row of [cmp.baseline].concat(cmp.guardrails)) {
    assert.ok(Array.isArray(row.cascadeMargins), row.guardId);
    assert.equal(row.cascadeMargins.length, row.crownTotal, row.guardId);
  }
  const brief = R.briefPayload("iam-wildcard", "zero-blast", "2026-11-24T00:00:00Z");
  assert.ok(Array.isArray(brief.baseline.cascadeMargins));
  assert.ok(Object.hasOwn(brief.baseline, "minCrownIsolationCost"));
  assert.ok(Array.isArray(brief.baseline.singleEdgeCrowns));
  assert.equal(R.verifyBrief(brief).intact, true);
});

test("W8 04: CSV and Markdown briefs expose isolation margins in every row", () => {
  const csv = R.briefCsv("db-migration", "iam-boundary", "t");
  const rows = csv.trimEnd().split(/\r?\n/).filter(l => !l.startsWith("#"));
  assert.match(rows[0], /severed_edges,min_isolation_cost,single_edge_crowns$/);
  assert.equal(R.briefPayload("db-migration", "iam-boundary", "t").version, "2.1.0");
  for (const row of rows.slice(1)) assert.equal(row.split(",").length, 11, row);
  const md = R.briefMarkdown("db-migration", "iam-boundary", "t");
  assert.match(md, /Minimum crown isolation/);
  assert.match(md, /isolated|\d edge/);
});

/* ------------------------- min-cut edge cases --------------------------- */

test("W8 05: minCut returns immediately when source and sink are the same node", () => {
  const g = graph(["o", "a"], [{ a: "o", b: "a", cuts: [] }]);
  const mc = R.minCut(g, "o", "o", new Set());
  assert.equal(mc.value, 0);
  assert.deepEqual(mc.edges, []);
});

test("W8 06: minCut and reachFrom fail safe on malformed or unknown endpoints", () => {
  const empty = { origin: "missing", nodes: null, edges: null };
  assert.doesNotThrow(() => R.reachFrom(empty, new Set()));
  assert.equal(R.reachFrom(empty, new Set()).reached.size, 0);
  assert.deepEqual(R.minCut(empty, "missing", "other", new Set()), { edges: [], value: 0 });
  const g = graph(["o", "a"], [{ a: "o", b: "a", cuts: [] }]);
  assert.deepEqual(R.minCut(g, "o", "unknown", new Set()), { edges: [], value: 0 });
});

function bruteMinCut(nodes, edgeKeys, source, sink) {
  function reachesWith(cut) {
    const adj = new Map(nodes.map(id => [id, []]));
    for (const key of edgeKeys) {
      if (cut.has(key)) continue;
      const [a, b] = key.split("->");
      adj.get(a).push(b);
    }
    const seen = new Set([source]);
    const q = [source];
    for (let i = 0; i < q.length; i++) {
      for (const b of adj.get(q[i]) || []) {
        if (!seen.has(b)) { seen.add(b); q.push(b); }
      }
    }
    return seen.has(sink);
  }
  if (!reachesWith(new Set())) return 0;
  for (let size = 1; size <= edgeKeys.length; size++) {
    const idx = Array.from({ length: size }, (_, i) => i);
    for (;;) {
      const cut = new Set(idx.map(i => edgeKeys[i]));
      if (!reachesWith(cut)) return size;
      let p = size - 1;
      while (p >= 0 && idx[p] === edgeKeys.length - size + p) p--;
      if (p < 0) break;
      idx[p]++;
      for (let j = p + 1; j < size; j++) idx[j] = idx[j - 1] + 1;
    }
  }
  return edgeKeys.length;
}

test("W8 06b: uncuttable min-cuts return no partial edge list", () => {
  const g = graph(["o", "a", "b", "x"], [
    { a: "o", b: "a", cuts: [] }, { a: "a", b: "x", cuts: [] },
    { a: "o", b: "b", cuts: ["g"] }, { a: "b", b: "x", cuts: ["g"] }
  ]);
  const mc = R.minCut(g, "o", "x", new Set(), new Set(["o->b"]));
  assert.equal(mc.value, null);
  assert.equal(mc.uncuttable, true);
  assert.deepEqual(mc.edges, []);
});

test("W8 07: minCut matches brute force on seeded graphs with anti-parallel edges", () => {
  const nodes = ["s", "a", "b", "t"];
  const possible = [];
  for (const a of nodes) for (const b of nodes) if (a !== b) possible.push([a, b]);
  let state = 0x51f15e;
  const rnd = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
  for (let round = 0; round < 90; round++) {
    const edges = possible.filter(() => rnd() < 0.24).map(([a, b]) => ({ a, b, cuts: [] }));
    const g = graph(nodes.map(id => ({ id })), edges, "s");
    const keys = R.edgesOf(g).map(e => e.key);
    const mc = R.minCut(g, "s", "t", new Set());
    const expected = bruteMinCut(nodes, keys, "s", "t");
    assert.equal(mc.value, expected, `round ${round}: ${keys.join(",")}`);
    assert.equal(mc.edges.length, expected, `round ${round}: cut cardinality`);
    const after = new Set(mc.edges);
    const still = reaches(g, after).has("t");
    assert.equal(still, false, `round ${round}: returned cut must disconnect t`);
  }
});

/* --------------------- dry-run accessibility and motion ------------------ */

test("W8 08: dry-run canvas has role, fallback text and a numeric table alternative", () => {
  assert.match(html, /<canvas[^>]*id="dryRunCanvas"[^>]*role="img"/);
  assert.match(html, /aria-describedby="dryrun-stats"/);
  assert.match(html, /numeric summary and curve table/i);
  for (const id of ["dryRunData", "dryRunTableBody"]) assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /Modeled curve data/);
  assert.match(html, /<caption>Sampled modeled curve values/);
});

test("W8 09: dry-run renderer writes the table and distinguishes error rate by dash", () => {
  assert.ok(appJs.includes("renderDryRunTable(sim)"));
  assert.ok(appJs.includes("dryRunTableBody"));
  assert.ok(appJs.includes('i === sim.gateIndex ? "is-gate" : ""'));
  assert.ok(appJs.includes('drawLine(errorRate, yError, "#f87171", 1.4, 0, [2, 3])'));
  assert.ok(html.includes("swatch-error-dash"));
  assert.match(css, /\.swatch-error-dash/);
  assert.match(css, /repeating-linear-gradient\(90deg, #f87171/);
});

test("W8 10: canvas resize avoids bitmap resets on unchanged dimensions", () => {
  assert.ok(appJs.includes("if (canvas.width !== W || canvas.height !== H)"));
  const start = appJs.indexOf("function startDryRunAnimation");
  const end = appJs.indexOf("// ---- Header", start);
  const block = appJs.slice(start, end);
  assert.equal((block.match(/canvas\.width = W/g) || []).length, 1);
  assert.equal((block.match(/canvas\.height = H/g) || []).length, 1);
});

/* ---------------------------- UI and audit ------------------------------ */

test("W8 11: containment detail renders exact margin rows with styling", () => {
  assert.ok(uiJs.includes("Cascade isolation margins"));
  assert.ok(uiJs.includes("margin.cutEdges.join"));
  assert.ok(uiJs.includes("margin-row"));
  for (const cls of ["margin-list", "margin-row", "margin-target", "margin-cost", "margin-edges", "is-fragile", "is-isolated"]) {
    assert.ok(css.includes(cls), cls);
  }
});

test("W8 12: browser audit compares exact values instead of truthy wrong output", () => {
  assert.ok(auditJs.includes("verdictText === 'BLOCKED'"));
  assert.ok(auditJs.includes("pressed === 'true'"));
  assert.ok(auditJs.includes("rowCount === 6"));
  assert.ok(auditJs.includes("selfState.pass === selfState.total"));
  assert.ok(auditJs.includes("mobileSelf.pass === mobileSelf.total"));
  assert.equal(auditJs.includes("self-tests report 20/20 in page"), false);
});

test("W8 13: browser audit covers margins and the dry-run text alternative", () => {
  assert.ok(auditJs.includes("cascade isolation margins render one row per crown jewel"));
  assert.ok(auditJs.includes("dry-run chart has a text table with one gate row"));
  assert.ok(auditJs.includes("dryRunTableBody tr.is-gate"));
});

test("W8 14: no forbidden dashes entered the wave 8 UI or test files", () => {
  for (const rel of ["index.html", "styles.css", "js/app.js", "js/remediate-ui.js", "js/remediate-lab.js", "blast-radius-audit.mjs", "tests/wave8.test.cjs"]) {
    assert.equal(read(rel).includes(String.fromCharCode(8212)) || read(rel).includes(String.fromCharCode(8211)), false, rel);
  }
});
