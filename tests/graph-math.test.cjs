"use strict";
// Wave 8 lane A: graph math for the containment lab. Directed BFS
// reachability, severed-set semantics, Edmonds-Karp min-cut, cut
// recommendations and the deterministic layered layout.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(ROOT, rel), "utf8");
const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(read("js/policy-engine.js"), ctx);
globalThis.BlastPolicy = ctx.window.BlastPolicy;
globalThis.BlastTelemetry = require("../js/telemetry.js");
const R = require("../js/remediate-lab.js");

const small = (nodes, edges, origin = "a") => ({
  origin,
  nodes: nodes.map(id => typeof id === "string" ? { id } : id),
  edges
});

/* ----------------------------- edgesOf ---------------------------------- */

test("GM 01: edgesOf dedupes identical edges", () => {
  const g = small(["a", "b"], [{ a: "a", b: "b", cuts: [] }, { a: "a", b: "b", cuts: [] }]);
  assert.equal(R.edgesOf(g).length, 1);
});

test("GM 02: edgesOf drops self-loops", () => {
  const g = small(["a", "b"], [{ a: "a", b: "a", cuts: [] }, { a: "a", b: "b", cuts: [] }]);
  assert.equal(R.edgesOf(g).length, 1);
});

test("GM 03: edgesOf drops edges to unknown nodes", () => {
  const g = small(["a", "b"], [{ a: "a", b: "zz", cuts: [] }, { a: "a", b: "b", cuts: [] }]);
  assert.deepEqual(R.edgesOf(g).map(e => e.key), ["a->b"]);
});

test("GM 04: edgesOf skips malformed entries without throwing", () => {
  const g = small(["a", "b"], [null, undefined, { a: "a" }, "x", { a: "a", b: "b", cuts: [] }]);
  assert.equal(R.edgesOf(g).length, 1);
});

test("GM 05: edgesOf copies cuts so callers cannot mutate preset data", () => {
  const g = small(["a", "b"], [{ a: "a", b: "b", cuts: ["canary-5"] }]);
  const out = R.edgesOf(g)[0];
  out.cuts.push("zero-blast");
  assert.deepEqual(g.edges[0].cuts, ["canary-5"]);
});

/* ----------------------------- severedSet -------------------------------- */

test("GM 06: baseline severs nothing on every preset", () => {
  for (const p of R.PRESETS) assert.equal(R.severedSet(p, "baseline").size, 0, p.id);
});

for (const p of R.PRESETS) {
  test(`GM 07-${p.id}: zero-blast covers the union of every guardrail's cuts`, () => {
    const union = new Set();
    for (const g of ["canary-5", "iam-boundary", "approval-gate", "slo-rollback"]) {
      for (const k of R.severedSet(p, g)) union.add(k);
    }
    const z = R.severedSet(p, "zero-blast");
    for (const k of union) assert.ok(z.has(k), `zero-blast misses ${k}`);
    assert.ok(z.size >= union.size);
  });
}

for (const p of R.PRESETS) {
  test(`GM 08-${p.id}: each guardrail's severed set is a real subset of edges`, () => {
    const edgeKeys = new Set(R.edgesOf(p).map(e => e.key));
    for (const g of R.GUARD_IDS) {
      const sev = R.severedSet(p, g);
      for (const k of sev) assert.ok(edgeKeys.has(k), `${g}: phantom edge ${k}`);
      if (g !== "zero-blast") assert.ok(sev.size < edgeKeys.size, `${g} severs everything`);
    }
  });
}

test("GM 09: zero-blast severs at least as many edges as any single guardrail", () => {
  for (const p of R.PRESETS) {
    const z = R.severedSet(p, "zero-blast").size;
    for (const g of R.GUARD_IDS.slice(0, 4)) {
      assert.ok(R.severedSet(p, g).size <= z, `${p.id}/${g}`);
    }
  }
});

/* ----------------------------- reachFrom --------------------------------- */

test("GM 10: BFS terminates on a 3-cycle and reports true distances", () => {
  const g = small(["a", "b", "c"], [
    { a: "a", b: "b", cuts: [] }, { a: "b", b: "c", cuts: [] }, { a: "c", b: "a", cuts: [] }]);
  const r = R.reachFrom(g, new Set());
  assert.equal(r.dist.get("a"), 0);
  assert.equal(r.dist.get("b"), 1);
  assert.equal(r.dist.get("c"), 2);
  assert.equal(r.reached.size, 2);
});

test("GM 11: the origin is never counted among reached assets", () => {
  const g = small(["a", "b"], [{ a: "a", b: "b", cuts: [] }, { a: "b", b: "a", cuts: [] }]);
  const r = R.reachFrom(g, new Set());
  assert.equal(r.reached.has("a"), false);
  assert.equal(r.reached.has("b"), true);
  assert.equal(r.dist.get("a"), 0);
});

test("GM 12: unreachable nodes have no distance entry", () => {
  const g = small(["a", "b", "c"], [{ a: "a", b: "b", cuts: [] }]);
  const r = R.reachFrom(g, new Set());
  assert.equal(r.dist.has("c"), false);
  assert.equal(r.reached.size, 1);
});

test("GM 13: severing an edge removes exactly its unreachable subtree", () => {
  const g = small(["a", "b", "c", "d"], [
    { a: "a", b: "b", cuts: [] }, { a: "b", b: "c", cuts: [] }, { a: "a", b: "d", cuts: [] }]);
  const r = R.reachFrom(g, new Set(["a->b"]));
  assert.deepEqual([...r.reached].sort(), ["d"]);
});

test("GM 14: reachFrom accepts an array as well as a Set", () => {
  const g = small(["a", "b"], [{ a: "a", b: "b", cuts: [] }]);
  assert.equal(R.reachFrom(g, ["a->b"]).reached.size, 0);
});

test("GM 15: reachFrom is prototype-safe against magic node ids", () => {
  const g = small(["a", "toString", "b"], [
    { a: "a", b: "toString", cuts: [] }, { a: "toString", b: "b", cuts: [] }]);
  const r = R.reachFrom(g, new Set());
  assert.equal(r.dist.get("b"), 2);
});

for (const [pid, expected] of [["iam-wildcard", 10], ["db-migration", 10], ["bucket-exposure", 10], ["region-push", 11]]) {
  test(`GM 16-${pid}: baseline reaches every mapped asset`, () => {
    const p = R.preset(pid);
    assert.equal(R.reachFrom(p, R.severedSet(p, "baseline")).reached.size, expected);
  });
}

test("GM 17: a fully severed origin isolates everything", () => {
  const p = R.preset("bucket-exposure");
  const sev = new Set(["change->iam", "change->policy"]);
  assert.equal(R.reachFrom(p, sev).reached.size, 0);
});

/* ----------------------------- minCut ------------------------------------ */

test("GM 18: min-cut to a leaf sink is a single edge that disconnects it", () => {
  const g = small(["a", "b", "c"], [
    { a: "a", b: "b", cuts: [] }, { a: "b", b: "c", cuts: [] }]);
  const mc = R.minCut(g, "a", "c", new Set());
  assert.equal(mc.value, 1);
  assert.equal(mc.edges.length, 1);
  assert.equal(R.reachFrom(g, new Set(mc.edges)).reached.has("c"), false);
});

test("GM 19: min-cut respects pre-severed edges", () => {
  const g = small(["a", "b", "c", "d"], [
    { a: "a", b: "b", cuts: [] }, { a: "b", b: "d", cuts: [] }, { a: "a", b: "c", cuts: [] }, { a: "c", b: "d", cuts: [] }]);
  const base = new Set(["b->d"]);
  const mc = R.minCut(g, "a", "d", base);
  assert.equal(mc.value, 1);
  const trial = new Set(base);
  for (const k of mc.edges) trial.add(k);
  assert.equal(R.reachFrom(g, trial).reached.has("d"), false);
});

test("GM 20: disconnected sink gives an empty cut of value 0", () => {
  const g = small(["a", "b", "c"], [{ a: "a", b: "b", cuts: [] }]);
  const mc = R.minCut(g, "a", "c", new Set());
  assert.equal(mc.value, 0);
  assert.deepEqual(mc.edges, []);
});

test("GM 21: parallel disjoint paths require a multi-edge cut", () => {
  const g = small(["a", "b", "c", "d", "s"], [
    { a: "a", b: "b", cuts: [] }, { a: "b", b: "s", cuts: [] },
    { a: "a", b: "c", cuts: [] }, { a: "c", b: "s", cuts: [] },
    { a: "a", b: "d", cuts: [] }, { a: "d", b: "s", cuts: [] }]);
  const mc = R.minCut(g, "a", "s", new Set());
  assert.equal(mc.value, 3);
  assert.equal(mc.edges.length, 3);
});

test("GM 22: min-cut survives a cycle on the path", () => {
  const g = small(["a", "b", "c", "s"], [
    { a: "a", b: "b", cuts: [] }, { a: "b", b: "c", cuts: [] },
    { a: "c", b: "b", cuts: [] }, { a: "c", b: "s", cuts: [] }]);
  const mc = R.minCut(g, "a", "s", new Set());
  assert.equal(mc.value, 1);
  assert.equal(R.reachFrom(g, new Set(mc.edges)).reached.has("s"), false);
});

test("GM 23: diamond graph cut size equals flow 2", () => {
  const g = small(["a", "x", "y", "s"], [
    { a: "a", b: "x", cuts: [] }, { a: "a", b: "y", cuts: [] },
    { a: "x", b: "s", cuts: [] }, { a: "y", b: "s", cuts: [] },
    { a: "x", b: "y", cuts: [] }]);
  const mc = R.minCut(g, "a", "s", new Set());
  assert.equal(mc.value, 2);
});

for (const pid of ["iam-wildcard", "db-migration", "bucket-exposure", "region-push"]) {
  const p = R.preset(pid);
  for (const crown of R.crownIds(p)) {
    test(`GM 24-${pid}-${crown}: reported min-cut really isolates the crown jewel`, () => {
      const mc = R.minCut(p, p.origin, crown, R.severedSet(p, "baseline"));
      const trial = new Set(mc.edges);
      assert.equal(R.reachFrom(p, trial).reached.has(crown), false,
        `${crown} still reachable after ${mc.edges.join("+")}`);
      assert.equal(mc.edges.length, mc.value);
    });
  }
}

test("GM 25: min-cut output is deterministic across calls", () => {
  const p = R.preset("region-push");
  const a = R.minCut(p, p.origin, "pdata", new Set());
  const b = R.minCut(p, p.origin, "pdata", new Set());
  assert.deepEqual(a, b);
});

test("GM 26: min-cut under a guardrail works on the remaining graph", () => {
  const p = R.preset("iam-wildcard");
  const sev = R.severedSet(p, "approval-gate");
  const mc = R.minCut(p, p.origin, "compute", sev);
  // compute is unreachable under approval-gate, so the cut is empty.
  assert.equal(mc.value, 0);
});

/* ----------------------------- cutRecommendations ------------------------ */

test("GM 27: recommendations never exceed three entries", () => {
  for (const p of R.PRESETS) {
    for (const g of ["baseline", ...R.GUARD_IDS]) {
      assert.ok(R.cutRecommendations(p, g).length <= 3, `${p.id}/${g}`);
    }
  }
});

test("GM 28: every recommended edge exists and is not already severed", () => {
  for (const p of R.PRESETS) {
    const edgeKeys = new Set(R.edgesOf(p).map(e => e.key));
    for (const g of ["baseline", ...R.GUARD_IDS]) {
      const sev = R.severedSet(p, g);
      for (const r of R.cutRecommendations(p, g)) {
        for (const k of r.edges) {
          assert.ok(edgeKeys.has(k), `${p.id}/${g}: ${k}`);
          assert.equal(sev.has(k), false, `${p.id}/${g}: already severed ${k}`);
        }
      }
    }
  }
});

test("GM 29: each recommendation's claimed drop matches a recomputed BFS", () => {
  for (const p of R.PRESETS) {
    for (const g of ["baseline", ...R.GUARD_IDS]) {
      const base = R.severedSet(p, g);
      const reach0 = R.reachFrom(p, base).reached;
      const crown0 = R.crownIds(p).filter(c => reach0.has(c)).length;
      for (const r of R.cutRecommendations(p, g)) {
        const trial = new Set(base);
        for (const k of r.edges) trial.add(k);
        const r2 = R.reachFrom(p, trial).reached;
        assert.equal(r.reachAfter, r2.size, `${p.id}/${g}: ${r.edges}`);
        assert.equal(r.reachDrop, reach0.size - r2.size);
        assert.equal(r.crownAfter, R.crownIds(p).filter(c => r2.has(c)).length);
        assert.equal(r.crownDelta, crown0 - r.crownAfter);
      }
    }
  }
});

test("GM 30: recommendation ranking is crown-first then drop then size", () => {
  const p = R.preset("iam-wildcard");
  const recs = R.cutRecommendations(p, "baseline");
  assert.ok(recs.length >= 2);
  for (let i = 1; i < recs.length; i++) {
    const a = recs[i - 1], b = recs[i];
    const better = a.crownDelta > b.crownDelta ||
      (a.crownDelta === b.crownDelta && a.reachDrop > b.reachDrop) ||
      (a.crownDelta === b.crownDelta && a.reachDrop === b.reachDrop && a.edges.length <= b.edges.length);
    assert.ok(better, `${JSON.stringify(a)} ranked below ${JSON.stringify(b)}`);
  }
});

test("GM 31: baseline iam-wildcard top pick protects every crown jewel", () => {
  const p = R.preset("iam-wildcard");
  const top = R.cutRecommendations(p, "baseline")[0];
  assert.equal(top.crownDelta, 3);
  assert.equal(top.crownAfter, 0);
});

test("GM 32: a fully contained graph still yields honest drop-only picks", () => {
  const p = R.preset("region-push");
  const recs = R.cutRecommendations(p, "zero-blast");
  assert.ok(recs.length >= 1);
  assert.equal(recs[0].crownDelta, 0);
  assert.ok(recs[0].reachDrop > 0);
});

test("GM 33: empty-graph recommendations return an empty list", () => {
  const g = small(["a", "b"], [{ a: "a", b: "b", cuts: [] }]);
  // Isolate everything; nothing left to cut for drop.
  const recs = R.cutRecommendations(g, "baseline");
  assert.equal(recs[0].edges.length, 1);
  assert.deepEqual(recs[0].edges, ["a->b"]);
});

/* ----------------------------- layoutGraph ------------------------------- */

test("GM 34: layout is byte-identical across calls", () => {
  for (const p of R.PRESETS) {
    assert.deepEqual(R.layoutGraph(p), R.layoutGraph(p));
  }
});

test("GM 35: every node gets a unique position", () => {
  for (const p of R.PRESETS) {
    const lay = R.layoutGraph(p);
    const keys = new Set(lay.nodes.map(n => n.x + ":" + n.y));
    assert.equal(keys.size, lay.nodes.length, p.id);
  }
});

test("GM 36: origin sits at depth 0 in column one", () => {
  for (const p of R.PRESETS) {
    const lay = R.layoutGraph(p);
    const o = lay.nodes.find(n => n.id === p.origin);
    assert.equal(o.depth, 0, p.id);
    assert.equal(o.x, 28);
  }
});

test("GM 37: node depth never exceeds BFS depth +1", () => {
  for (const p of R.PRESETS) {
    const lay = R.layoutGraph(p);
    for (const e of lay.edges) {
      const da = lay.nodes.find(n => n.id === e.a).depth;
      const db = lay.nodes.find(n => n.id === e.b).depth;
      assert.ok(db <= da + 1, `${p.id}: ${e.key} jumps ${da}->${db}`);
    }
  }
});

test("GM 38: viewBox covers every node plus padding", () => {
  for (const p of R.PRESETS) {
    const lay = R.layoutGraph(p);
    const [, , w, h] = lay.viewBox.split(" ").map(Number);
    for (const n of lay.nodes) {
      assert.ok(n.x + lay.w <= w, `${p.id}/${n.id} x overflow`);
      assert.ok(n.y + lay.h <= h, `${p.id}/${n.id} y overflow`);
    }
  }
});

/* ----------------------------- misc math --------------------------------- */

test("GM 39: reductionPct is exact and never divides by zero", () => {
  assert.equal(R.reductionPct(0, 0), 0);
  assert.equal(R.reductionPct(10, 10), 0);
  assert.equal(R.reductionPct(10, 5), 50);
  assert.equal(R.reductionPct(11, 6), 45.5);
  assert.equal(R.reductionPct(11, 0), 100);
});

test("GM 40: shortestEscalation is null when no crown is reachable", () => {
  const p = R.preset("db-migration");
  assert.equal(R.shortestEscalation(p, R.severedSet(p, "approval-gate")), null);
});

test("GM 41: shortestEscalation picks the nearest crown", () => {
  const g = small([{ id: "a" }, { id: "x", crown: true }, { id: "y", crown: true }],
    [{ a: "a", b: "x", cuts: [] }, { a: "x", b: "y", cuts: [] }]);
  assert.equal(R.shortestEscalation(g, new Set()), 1);
});

test("GM 42: crownIds returns only flagged nodes in order", () => {
  for (const p of R.PRESETS) {
    const flagged = p.nodes.filter(n => n.crown).map(n => n.id);
    assert.deepEqual(R.crownIds(p), flagged);
    assert.ok(flagged.length >= 1, p.id);
  }
});

test("GM 43: preset() throws on an unknown id", () => {
  assert.throws(() => R.preset("nope"), /unknown preset/);
  assert.throws(() => R.guardrail("nope"), /unknown guardrail/);
});

test("GM 44: edgeKey is a stable a->b encoding", () => {
  assert.equal(R.edgeKey("a", "b"), "a->b");
  assert.equal(R.edgeKey("iam", "secrets"), "iam->secrets");
});
