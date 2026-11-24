"use strict";
// Wave 8 lane B: containment lab data integrity, comparator metrics,
// checksummed brief exports, URL-hash bookmarks and the self-test runner.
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

/* ----------------------------- preset catalog ---------------------------- */

test("RL 01: exactly four incident presets ship with unique ids", () => {
  assert.equal(R.PRESETS.length, 4);
  assert.equal(new Set(R.PRESETS.map(p => p.id)).size, 4);
  for (const p of R.PRESETS) {
    assert.ok(p.title && p.short && p.summary && p.origin, p.id);
  }
});

test("RL 02: exactly six guardrail variants ship with unique ids", () => {
  assert.equal(R.GUARDRAILS.length, 6);
  assert.equal(R.GUARD_IDS.length, 5);
  for (const g of R.GUARDRAILS) {
    assert.ok(g.id && g.name && g.short && g.desc, g.id);
  }
  assert.equal(R.GUARDRAILS[0].id, "baseline");
});

for (const p of R.PRESETS) {
  test(`RL 03-${p.id}: plan text exists for every guardrail id`, () => {
    assert.equal(Object.keys(p.plans).sort().join(","), "approval-gate,baseline,canary-5,iam-boundary,slo-rollback,zero-blast");
    for (const id of R.GUARD_IDS.concat("baseline")) assert.ok(p.plans[id].length > 8, id);
  });
}

for (const p of R.PRESETS) {
  test(`RL 04-${p.id}: node ids unique, origin declared, crowns present`, () => {
    const ids = p.nodes.map(n => n.id);
    assert.equal(new Set(ids).size, ids.length);
    assert.ok(ids.includes(p.origin));
    assert.ok(p.nodes.filter(n => n.crown).length >= 1);
    assert.ok(p.nodes.every(n => n.label && n.sub), p.id);
  });
}

for (const p of R.PRESETS) {
  test(`RL 05-${p.id}: edges reference real nodes and real guardrail ids`, () => {
    const ids = new Set(p.nodes.map(n => n.id));
    for (const e of p.edges) {
      assert.ok(ids.has(e.a) && ids.has(e.b), JSON.stringify(e));
      assert.notEqual(e.a, e.b);
      for (const c of e.cuts) assert.ok(R.GUARD_IDS.includes(c), `bad cut id ${c}`);
    }
  });
}

for (const p of R.PRESETS) {
  test(`RL 06-${p.id}: directed graph is acyclic (Kahn emits every node)`, () => {
    const edges = R.edgesOf(p);
    const indeg = new Map(p.nodes.map(n => [n.id, 0]));
    for (const e of edges) indeg.set(e.b, indeg.get(e.b) + 1);
    const queue = p.nodes.filter(n => indeg.get(n.id) === 0).map(n => n.id);
    let emitted = 0;
    while (queue.length) {
      const at = queue.shift();
      emitted++;
      for (const e of edges) {
        if (e.a !== at) continue;
        indeg.set(e.b, indeg.get(e.b) - 1);
        if (indeg.get(e.b) === 0) queue.push(e.b);
      }
    }
    assert.equal(emitted, p.nodes.length, "a cycle left unprocessed nodes");
  });
}

/* ----------------------------- comparator -------------------------------- */

const EXPECT = {
  "iam-wildcard": {
    baseline:       { v: "BLOCKED",           s: 100, r: 10, red: 0,    c: 3, t: 3, hops: 2,    sev: 0 },
    "canary-5":     { v: "BLOCKED",           s: 100, r: 8,  red: 20,   c: 3, t: 3, hops: 2,    sev: 1 },
    "iam-boundary": { v: "APPROVAL_REQUIRED", s: 22,  r: 7,  red: 30,   c: 2, t: 3, hops: 4,    sev: 4 },
    "approval-gate":{ v: "APPROVAL_REQUIRED", s: 22,  r: 3,  red: 70,   c: 0, t: 3, hops: null, sev: 4 },
    "slo-rollback": { v: "BLOCKED",           s: 100, r: 9,  red: 10,   c: 3, t: 3, hops: 2,    sev: 1 },
    "zero-blast":   { v: "ALLOW",             s: 0,   r: 3,  red: 70,   c: 0, t: 3, hops: null, sev: 8 },
  },
  "db-migration": {
    baseline:       { v: "BLOCKED",           s: 35, r: 10, red: 0,   c: 3, t: 3, hops: 3,    sev: 0 },
    "canary-5":     { v: "BLOCKED",           s: 35, r: 7,  red: 30,  c: 1, t: 3, hops: 4,    sev: 3 },
    "iam-boundary": { v: "APPROVAL_REQUIRED", s: 22, r: 8,  red: 20,  c: 2, t: 3, hops: 3,    sev: 2 },
    "approval-gate":{ v: "APPROVAL_REQUIRED", s: 22, r: 5,  red: 50,  c: 0, t: 3, hops: null, sev: 4 },
    "slo-rollback": { v: "BLOCKED",           s: 35, r: 9,  red: 10,  c: 3, t: 3, hops: 3,    sev: 1 },
    "zero-blast":   { v: "ALLOW",             s: 0,  r: 4,  red: 60,  c: 0, t: 3, hops: null, sev: 6 },
  },
  "bucket-exposure": {
    baseline:       { v: "BLOCKED",           s: 35, r: 10, red: 0,   c: 3, t: 3, hops: 3,    sev: 0 },
    "canary-5":     { v: "BLOCKED",           s: 35, r: 4,  red: 60,  c: 1, t: 3, hops: 3,    sev: 2 },
    "iam-boundary": { v: "APPROVAL_REQUIRED", s: 22, r: 3,  red: 70,  c: 1, t: 3, hops: 3,    sev: 3 },
    "approval-gate":{ v: "APPROVAL_REQUIRED", s: 22, r: 3,  red: 70,  c: 1, t: 3, hops: 3,    sev: 3 },
    "slo-rollback": { v: "BLOCKED",           s: 35, r: 9,  red: 10,  c: 3, t: 3, hops: 3,    sev: 1 },
    "zero-blast":   { v: "ALLOW",             s: 0,  r: 1,  red: 90,  c: 0, t: 3, hops: null, sev: 7 },
  },
  "region-push": {
    baseline:       { v: "BLOCKED",           s: 54, r: 11, red: 0,    c: 3, t: 3, hops: 4,    sev: 0 },
    "canary-5":     { v: "APPROVAL_REQUIRED", s: 22, r: 6,  red: 45.5, c: 2, t: 3, hops: 4,    sev: 4 },
    "iam-boundary": { v: "BLOCKED",           s: 54, r: 9,  red: 18.2, c: 2, t: 3, hops: 4,    sev: 3 },
    "approval-gate":{ v: "APPROVAL_REQUIRED", s: 22, r: 7,  red: 36.4, c: 0, t: 3, hops: null, sev: 4 },
    "slo-rollback": { v: "BLOCKED",           s: 54, r: 10, red: 9.1,  c: 3, t: 3, hops: 4,    sev: 3 },
    "zero-blast":   { v: "ALLOW",             s: 0,  r: 3,  red: 72.7, c: 0, t: 3, hops: null, sev: 12 },
  },
};

for (const [pid, rows] of Object.entries(EXPECT)) {
  const cmp = R.compare(pid);
  for (const [gid, e] of Object.entries(rows)) {
    test(`RL 07-${pid}/${gid}: verdict score reach reduction crown hops severed`, () => {
      const m = cmp.rows[gid];
      assert.equal(m.verdict, e.v, "verdict");
      assert.equal(m.score, e.s, "score");
      assert.equal(m.reachableCount, e.r, "reach");
      assert.equal(m.blastReductionPct, e.red, "reduction");
      assert.equal(m.crownExposedCount, e.c, "crown exposed");
      assert.equal(m.crownTotal, e.t, "crown total");
      assert.equal(m.shortestEscalation, e.hops, "escalation hops");
      assert.equal(m.severedEdgeIds.length, e.sev, "severed count");
      assert.equal(m.baselineCount, rows.baseline.r, "baseline denominator");
    });
  }
}

test("RL 08: comparator returns baseline + five guardrail rows in order", () => {
  for (const p of R.PRESETS) {
    const cmp = R.compare(p.id);
    assert.equal(cmp.baseline.guardId, "baseline");
    assert.deepEqual(cmp.guardrails.map(m => m.guardId), R.GUARD_IDS);
    assert.equal(cmp.presetId, p.id);
    assert.equal(cmp.title, p.title);
    assert.deepEqual(Object.keys(cmp.rows).sort(), ["approval-gate", "baseline", "canary-5", "iam-boundary", "slo-rollback", "zero-blast"]);
  }
});

test("RL 09: no guardrail ever worsens reach or crown exposure", () => {
  for (const p of R.PRESETS) {
    const cmp = R.compare(p.id);
    for (const m of cmp.guardrails) {
      assert.ok(m.reachableCount <= cmp.baseline.reachableCount, `${p.id}/${m.guardId}`);
      assert.ok(m.crownExposedCount <= cmp.baseline.crownExposedCount, `${p.id}/${m.guardId}`);
      assert.ok(m.blastReductionPct >= 0);
    }
  }
});

test("RL 10: zero-blast always exposes zero crown jewels and ALLOWs", () => {
  for (const p of R.PRESETS) {
    const m = R.compare(p.id).rows["zero-blast"];
    assert.equal(m.verdict, "ALLOW", p.id);
    assert.equal(m.score, 0);
    assert.equal(m.crownExposedCount, 0);
    assert.equal(m.shortestEscalation, null);
  }
});

test("RL 11: metric verdicts come from the real scanner on the plan text", () => {
  const P = globalThis.BlastPolicy, T = globalThis.BlastTelemetry;
  for (const p of R.PRESETS) {
    for (const gid of R.GUARD_IDS.concat("baseline")) {
      const m = R.metricsFor(p, gid);
      const analysis = P.analyze(p.plans[gid]);
      const v = T.verdict(analysis);
      assert.equal(m.score, analysis.score, `${p.id}/${gid} score`);
      assert.equal(m.verdict, v.status, `${p.id}/${gid} verdict`);
      assert.equal(m.verdictLabel, v.label, `${p.id}/${gid} label`);
      assert.equal(m.findingCount, analysis.findings.length);
    }
  }
});

test("RL 12: reachable ids are sorted and exclude the origin", () => {
  for (const p of R.PRESETS) {
    for (const gid of R.GUARD_IDS) {
      const m = R.metricsFor(p, gid);
      assert.deepEqual(m.reachableIds, [...m.reachableIds].sort());
      assert.ok(!m.reachableIds.includes(p.origin));
    }
  }
});

test("RL 13: severed edge ids are sorted and real", () => {
  for (const p of R.PRESETS) {
    const keys = new Set(R.edgesOf(p).map(e => e.key));
    for (const gid of R.GUARD_IDS) {
      const m = R.metricsFor(p, gid);
      assert.deepEqual(m.severedEdgeIds, [...m.severedEdgeIds].sort());
      for (const k of m.severedEdgeIds) assert.ok(keys.has(k));
    }
  }
});

test("RL 14: compare throws on an unknown preset", () => {
  assert.throws(() => R.compare("nope"), /unknown preset/);
});

/* ----------------------------- brief payloads ----------------------------- */

test("RL 15: brief payload is fully checksummed and verifies intact", () => {
  const b = R.briefPayload("iam-wildcard", "approval-gate", "2026-11-22T00:00:00.000Z");
  assert.equal(b.brief, "BlastRadius Zero - Change-Safety Comparison Brief");
  assert.equal(b.integrity.algo, "sha256");
  assert.equal(b.integrity.signed, false);
  assert.match(b.integrity.digest, /^[0-9a-f]{64}$/);
  assert.equal(R.verifyBrief(b).intact, true);
});

test("RL 16: every brief format says the digest is not a signature", () => {
  const json = R.briefPayload("region-push", "zero-blast", "t");
  assert.match(json.integrity.note, /not a signature/i);
  assert.match(json.disclosure, /not a signature/i);
  assert.match(R.briefCsv("region-push", "zero-blast", "t"), /unsigned deterministic analysis/i);
  assert.match(R.briefMarkdown("region-push", "zero-blast", "t"), /not a signature/i);
  for (const s of [JSON.stringify(json), R.briefCsv("region-push", "zero-blast", "t"), R.briefMarkdown("region-push", "zero-blast", "t")]) {
    assert.doesNotMatch(s, /signed by|certificate|attested by/i);
  }
});

test("RL 17: tampering with any field is caught by verifyBrief", () => {
  const b = R.briefPayload("db-migration", "canary-5", "t");
  const t1 = JSON.parse(JSON.stringify(b));
  t1.generatedAt = "tampered";
  assert.equal(R.verifyBrief(t1).intact, false, "generatedAt");
  const t2 = JSON.parse(JSON.stringify(b));
  t2.preset.id = "tampered";
  assert.equal(R.verifyBrief(t2).intact, false, "preset.id");
  const t3 = JSON.parse(JSON.stringify(b));
  t3.selected = "baseline";
  assert.equal(R.verifyBrief(t3).intact, false, "selected");
  const t4 = JSON.parse(JSON.stringify(b));
  t4.guardrails[0].score += 7;
  assert.equal(R.verifyBrief(t4).intact, false, "nested score");
  const t5 = JSON.parse(JSON.stringify(b));
  t5.guardrails[0].severedEdges.push("x->y");
  assert.equal(R.verifyBrief(t5).intact, false, "severedEdges");
});

test("RL 18: recomputing the fingerprint honestly re-seals a payload", () => {
  const T = globalThis.BlastTelemetry;
  const b = R.briefPayload("bucket-exposure", "iam-boundary", "t");
  const t = JSON.parse(JSON.stringify(b));
  t.baseline.score = 0;
  assert.equal(R.verifyBrief(t).intact, false);
  // Recomputing the digest over the edited bytes reseals it - proving the
  // digest covers exactly the payload minus the integrity block.
  t.integrity.digest = T.auditFingerprint(t);
  assert.equal(R.verifyBrief(t).intact, true);
});

test("RL 19: missing integrity fails closed", () => {
  const b = R.briefPayload("region-push", "baseline", "t");
  delete b.integrity;
  assert.equal(R.verifyBrief(b).intact, false);
  assert.equal(R.verifyBrief(null).intact, false);
  assert.equal(R.verifyBrief("x").intact, false);
});

test("RL 20: digests are deterministic for identical inputs", () => {
  const a = R.briefPayload("iam-wildcard", "zero-blast", "2026-01-01T00:00:00Z");
  const b = R.briefPayload("iam-wildcard", "zero-blast", "2026-01-01T00:00:00Z");
  assert.equal(a.integrity.digest, b.integrity.digest);
});

test("RL 21: different presets and guardrails produce different digests", () => {
  const seen = new Set();
  for (const p of R.PRESETS) {
    for (const g of R.GUARD_IDS) {
      seen.add(R.briefPayload(p.id, g, "t").integrity.digest);
    }
  }
  assert.equal(seen.size, 20);
});

test("RL 22: brief embeds the full comparison plus honest disclosures", () => {
  const b = R.briefPayload("db-migration", "iam-boundary", "t");
  assert.equal(b.guardrails.length, 5);
  assert.ok(b.baseline && b.preset && b.disclosure);
  assert.equal(b.selected, "iam-boundary");
  for (const r of [b.baseline].concat(b.guardrails)) {
    assert.ok(Array.isArray(r.severedEdges));
    assert.ok(Array.isArray(r.crownExposed));
    assert.ok(Array.isArray(r.topCuts));
    assert.ok(r.topCuts.length <= 3);
  }
});

/* ----------------------------- CSV brief --------------------------------- */

test("RL 23: CSV brief has meta lines, header and six metric rows in CRLF", () => {
  const csv = R.briefCsv("iam-wildcard", "canary-5", "t");
  assert.ok(csv.endsWith("\r\n") || csv.endsWith("\n"));
  const lines = csv.trimEnd().split(/\r?\n/);
  const meta = lines.filter(l => l.startsWith("#"));
  const table = lines.filter(l => !l.startsWith("#"));
  assert.ok(meta.length >= 3, "meta header lines");
  assert.equal(table.length, 7, "header + 6 rows");
  assert.equal(table[0].split(",").length, 11);
  assert.deepEqual(table.slice(1).map(l => l.split(",")[0]),
    ["baseline", "canary-5", "iam-boundary", "approval-gate", "slo-rollback", "zero-blast"]);
});

test("RL 24: multi-edge severed and crown cells stay inside one CSV field", () => {
  const csv = R.briefCsv("iam-wildcard", "approval-gate", "t");
  const lines = csv.trimEnd().split(/\r?\n/).filter(l => !l.startsWith("#"));
  for (const row of lines.slice(1)) {
    // Every data row must split into exactly 11 fields, so list cells use a
    // non-comma separator and stay inside their column.
    const fields = row.split(",");
    assert.equal(fields.length, 11, row);
  }
  const gate = lines.find(l => l.startsWith("approval-gate,"));
  assert.ok(gate.includes("|"), "severed list joins with | not commas");
});

test("RL 25: no CSV cell starts with a spreadsheet formula trigger", () => {
  const T = globalThis.BlastTelemetry;
  for (const cell of ["=cmd|'/c calc'!A1", "+1+1", "-2-2", "@SUM(1)", "\t=today()", "=1+1",
                      "normal", "5% canary", "a,b", 'say "hi"', "x\ny", " leading", "=,="]) {
    const out = T.csvCell(cell);
    assert.doesNotMatch(out.replace(/^"/, "").replace(/"$/, ""), /^[=+\-@\t\r]/, JSON.stringify(cell));
  }
  for (const p of R.PRESETS) {
    for (const g of R.GUARD_IDS.concat("baseline")) {
      const csv = R.briefCsv(p.id, g, "t");
      for (const line of csv.trimEnd().split(/\r?\n/)) {
        if (line.startsWith("#")) continue;
        for (const c of line.split(",")) {
          const un = c.replace(/^"/, "").replace(/"$/, "");
          assert.doesNotMatch(un, /^[=+\-@\t\r]/, `${p.id}/${g}: ${JSON.stringify(c)}`);
        }
      }
    }
  }
});

test("RL 26: integrity digest appears in the CSV meta block and covers rows", () => {
  const csv = R.briefCsv("region-push", "slo-rollback", "t");
  const lines = csv.trimEnd().split(/\r?\n/);
  const meta = lines.filter(l => l.startsWith("#"));
  assert.ok(meta.some(l => /^# integrity sha256 [0-9a-f]{64} /.test(l)), "digest line");
  const body = lines.filter(l => !l.startsWith("#")).join("\r\n") + "\r\n";
  const m = meta.join("\n").match(/# integrity sha256 ([0-9a-f]{64})/);
  assert.equal(globalThis.BlastTelemetry.sha256hex(body), m[1], "digest covers the table bytes");
});

/* ----------------------------- markdown brief ---------------------------- */

test("RL 27: markdown brief lists all six rows and honest checksum line", () => {
  const md = R.briefMarkdown("bucket-exposure", "zero-blast", "2026-02-02T00:00:00Z");
  assert.match(md, /# BlastRadius Zero - Change-Safety Brief/);
  assert.equal((md.match(/^\| /gm) || []).length, 7); // header + 6 rows
  assert.match(md, /not a signature/i);
  assert.match(md, /\*\*Digest:\*\* [0-9a-f]{64}/);
  assert.match(md, /\*\*Signed:\*\* false/);
  assert.match(md, /\*\*Algo:\*\* sha256/);
});

test("RL 28: markdown brief embeds preset, guardrail and metrics facts", () => {
  const md = R.briefMarkdown("iam-wildcard", "iam-boundary", "t");
  assert.match(md, /\*\*Preset:\*\*/);
  assert.match(md, /\*\*Selected guardrail:\*\*/);
  assert.match(md, /IAM permission boundary/i);
  assert.match(md, /Shortest escalation/);
});

/* ----------------------------- bookmarks --------------------------------- */

for (const p of R.PRESETS) {
  for (const g of R.GUARD_IDS.concat("baseline")) {
    test(`RL 29-${p.id}/${g}: bookmark round-trips through the hash codec`, () => {
      const enc = R.encodeBookmark({ p: p.id, g });
      assert.match(enc, /^brz=[A-Za-z0-9\-_=]+\.[0-9a-f]{10}$/);
      assert.deepEqual(R.decodeBookmark("#" + enc), { p: p.id, g });
    });
  }
}

test("RL 30: a one-character payload edit fails the digest check", () => {
  const enc = R.encodeBookmark({ p: "iam-wildcard", g: "zero-blast" });
  const body = enc.slice(4).split(".")[0];
  const flip = (body[0] === "A" ? "B" : "A") + body.slice(1);
  assert.equal(R.decodeBookmark("#brz=" + flip + "." + enc.split(".")[1]), null);
});

test("RL 31: a one-character suffix edit fails the digest check", () => {
  const enc = R.encodeBookmark({ p: "db-migration", g: "canary-5" });
  const [b, s] = enc.slice(4).split(".");
  const s2 = (s[0] === "a" ? "b" : "a") + s.slice(1);
  assert.equal(R.decodeBookmark("#brz=" + b + "." + s2), null);
});

test("RL 32: unknown ids in a well-formed bookmark are rejected", () => {
  const raw = Buffer.from(JSON.stringify({ p: "made-up", g: "baseline" })).toString("base64");
  assert.equal(R.decodeBookmark("#brz=" + raw + ".0000000000"), null);
  const raw2 = Buffer.from(JSON.stringify({ p: "iam-wildcard", g: "made-up" })).toString("base64");
  assert.equal(R.decodeBookmark("#brz=" + raw2 + ".0000000000"), null);
});

test("RL 33: malformed and empty hashes decode to null, never throw", () => {
  for (const h of ["", "#", "#brz=", "#brz=abc", "#brz=abc.", "#brz=.", "#brz=!!!.xxx",
                   "#brz=AAAA.1234", "#foo=bar", "#brz=" + "A".repeat(400) + ".0000000000",
                   null, undefined, 42]) {
    assert.equal(R.decodeBookmark(h), null, JSON.stringify(h));
  }
});

test("RL 34: decodeBookmark accepts a bare token without the leading #", () => {
  const enc = R.encodeBookmark({ p: "bucket-exposure", g: "approval-gate" });
  assert.deepEqual(R.decodeBookmark(enc), { p: "bucket-exposure", g: "approval-gate" });
});

test("RL 35: the decoder rejects hashes with extra segments (strict form)", () => {
  const enc = R.encodeBookmark({ p: "region-push", g: "iam-boundary" });
  assert.equal(R.decodeBookmark("#" + enc + "&x=1"), null);
  assert.equal(R.decodeBookmark("#" + enc + "#y"), null);
  assert.equal(R.decodeBookmark("#x=1&" + enc), null);
});

test("RL 36: encodeBookmark rejects garbage input", () => {
  for (const v of [null, {}, { p: "nope", g: "baseline" }, { p: "iam-wildcard", g: "nope" }, "x"]) {
    assert.equal(R.encodeBookmark(v), null, JSON.stringify(v));
  }
});

test("RL 37: bookmark encoding is deterministic", () => {
  const a = R.encodeBookmark({ p: "db-migration", g: "slo-rollback" });
  const b = R.encodeBookmark({ p: "db-migration", g: "slo-rollback" });
  assert.equal(a, b);
});

/* ----------------------------- self-tests -------------------------------- */

test("RL 38: selfTests returns a non-empty array of {name, pass, detail}", () => {
  const st = R.selfTests();
  assert.ok(st.length >= 15);
  for (const r of st) {
    assert.equal(typeof r.name, "string");
    assert.equal(typeof r.pass, "boolean");
    assert.equal(typeof r.detail, "string");
  }
});

test("RL 39: every shipped self-check currently passes", () => {
  const fails = R.selfTests().filter(r => !r.pass);
  assert.equal(fails.length, 0, fails.map(f => f.name).join(", "));
});

test("RL 40: self-test names are unique", () => {
  const names = R.selfTests().map(r => r.name);
  assert.equal(new Set(names).size, names.length);
});

test("RL 41: self-tests cover each promised class of check", () => {
  const names = R.selfTests().map(r => r.name).join(" | ").toLowerCase();
  for (const kw of ["cycle", "bfs", "cut", "csv", "tamper", "sha-256", "bookmark", "fails closed"]) {
    assert.ok(names.includes(kw), `missing ${kw}`);
  }
});

test("RL 42: selfTests is repeatable - same output every run", () => {
  assert.deepEqual(R.selfTests(), R.selfTests());
});

/* ----------------------------- sha256 ------------------------------------ */

test("RL 43: sha256hex matches FIPS 180-4 published vectors", () => {
  const T = globalThis.BlastTelemetry;
  const KAT = [
    ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    ["abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"],
    ["The quick brown fox jumps over the lazy dog", "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"],
  ];
  for (const [m, d] of KAT) assert.equal(T.sha256hex(m), d, JSON.stringify(m.slice(0, 24)));
});

test("RL 44: sha256hex matches crypto.subtle on binary and long inputs", async () => {
  const T = globalThis.BlastTelemetry;
  const subtle = (globalThis.crypto && crypto.subtle) ? crypto.subtle : null;
  if (!subtle) return;
  const samples = [
    "\x00\x01\x02\xff",
    "x".repeat(10_000),
    "multi\nline\ninput",
    "é accented utf-8",
    "{nested:{json:true}}",
  ];
  for (const s of samples) {
    const ref = Buffer.from(await subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
    assert.equal(T.sha256hex(s), ref, JSON.stringify(s.slice(0, 24)));
  }
});

test("RL 45: sha256hex handles multi-block and unicode input deterministically", () => {
  const T = globalThis.BlastTelemetry;
  const s = "data block " + "0123456789abcdef".repeat(200);
  assert.equal(T.sha256hex(s), T.sha256hex(s));
  assert.match(T.sha256hex("a".repeat(1_000_000)), /^[0-9a-f]{64}$/);
});
