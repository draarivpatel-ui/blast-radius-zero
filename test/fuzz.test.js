"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const gate = require("../js/manifest-gate.js");
const lab = require("../js/remediate-lab.js");

const scalar = fc.oneof(
  fc.integer({ min: -1000, max: 1100000 }),
  fc.double(),
  fc.string({ maxLength: 12 }),
  fc.boolean(),
  fc.constant(null),
  fc.constant(undefined)
);

test("fast-check compute manifests exactly match the cost schema and caps", () => {
  fc.assert(fc.property(scalar, scalar, scalar, (replicas, hourly, duration) => {
    const manifest = {
      version: 1,
      kind: "compute",
      parameters: { replicas, hourly_cost_cents: hourly, duration_minutes: duration }
    };
    const schema = Number.isSafeInteger(replicas) && replicas >= 1 && replicas <= 1000 &&
      Number.isSafeInteger(hourly) && hourly >= 0 && hourly <= 1000000 &&
      Number.isSafeInteger(duration) && duration >= 1 && duration <= 60;
    const expected = schema && replicas * hourly <= 5000 && replicas * hourly * duration <= 600000;
    const decision = gate.decide(manifest);
    assert.equal(decision.allowed, expected, JSON.stringify(manifest));
    if (!schema) assert.ok(decision.rules.includes("COST_SCHEMA") || decision.rules.includes("SCHEMA"));
    if (schema && !expected) assert.ok(decision.rules.includes("COST_CAP"));
  }), { seed: 0xB1A57, numRuns: 160 });
});

test("fast-check parent traversal beyond workspace depth is always rejected", () => {
  fc.assert(fc.property(
    fc.integer({ min: 0, max: 6 }),
    fc.integer({ min: 1, max: 6 }),
    (depth, extraParents) => {
      const input = "/workspace/" + "a/".repeat(depth) + "../".repeat(depth + extraParents) + "secret.txt";
      assert.equal(gate.scopedPath(input, "/workspace"), false, input);
    }
  ), { seed: 0xC46E, numRuns: 110 });
});

test("fast-check severing graph edges never widens directed reachability", () => {
  const graphCase = fc.integer({ min: 2, max: 7 }).chain((n) => fc.tuple(
    fc.constant(n),
    fc.array(
      fc.tuple(fc.integer({ min: 0, max: n - 1 }), fc.integer({ min: 0, max: n - 1 }))
        .filter(([a, b]) => a !== b),
      { maxLength: 8 }
    ),
    fc.integer({ min: 0, max: 255 })
  ));
  fc.assert(fc.property(graphCase, ([n, rawEdges, mask]) => {
    const nodes = Array.from({ length: n }, (_, i) => ({ id: "n" + i }));
    const graph = {
      origin: "n0",
      nodes,
      edges: rawEdges.map(([a, b]) => ({ a: "n" + a, b: "n" + b, cuts: [] }))
    };
    const edges = lab.edgesOf(graph);
    const severed = new Set();
    edges.forEach((edge, index) => {
      if (mask & (1 << index)) severed.add(edge.key);
    });
    const base = lab.reachFrom(graph, new Set());
    const cut = lab.reachFrom(graph, severed);
    assert.equal(cut.dist.get("n0"), 0);
    assert.equal(cut.reached.has("n0"), false);
    for (const id of cut.reached) assert.ok(base.reached.has(id), "severed graph reached a new node");
    for (const edge of edges) {
      if (severed.has(edge.key) || !cut.dist.has(edge.a)) continue;
      assert.ok(cut.dist.has(edge.b), `missing reachable target ${edge.key}`);
      assert.ok(cut.dist.get(edge.b) <= cut.dist.get(edge.a) + 1, `invalid BFS distance across ${edge.key}`);
    }
  }), { seed: 0x6EA11, numRuns: 120 });
});
