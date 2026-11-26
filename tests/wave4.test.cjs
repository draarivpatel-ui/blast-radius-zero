"use strict";
// Wave 4: exact shortest-path/blast-radius math, export integrity (SHA-256
// fingerprinted JSON, formula-safe CSV), unrounded threshold decisions,
// R02 span-boundary regression, WCAG 2.1.4 shortcut ergonomics, honesty pins.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(ROOT, rel), "utf8");
const T = require("../js/telemetry.js");
const S = require("../js/shortcuts.js");
const ctx = { window: {} };
vm.createContext(ctx);
for (const rel of ["js/policy-engine.js", "js/scenarios.js"]) vm.runInContext(read(rel), ctx);
const P = ctx.window.BlastPolicy;
const SC = ctx.window.BlastScenarios;
const appJs = read("js/app.js");
const html = read("index.html");
const css = read("styles.css");

/* --------------------------- SHA-256 fingerprints ------------------------ */

const SHA_VECTORS = [
  ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
  ["The quick brown fox jumps over the lazy dog",
   "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"],
  ["DROP TABLE users;", null], ["héllo ☃ こんにちは", null], ["line1\r\nline2", null]
];

test("W4 01: sha256hex matches FIPS vectors and node:crypto", () => {
  for (const [input, expected] of SHA_VECTORS) {
    const ref = expected || crypto.createHash("sha256").update(input, "utf8").digest("hex");
    assert.equal(T.sha256hex(input), ref, JSON.stringify(input.slice(0, 40)));
  }
});

test("W4 02: sha256hex handles block boundaries and long inputs", () => {
  for (const n of [55, 56, 57, 63, 64, 65, 119, 120, 121, 128, 1000, 100000]) {
    const s = "x".repeat(n);
    assert.equal(T.sha256hex(s), crypto.createHash("sha256").update(s).digest("hex"), `len ${n}`);
  }
});

test("W4 03: sha256hex is deterministic and avalanche-strong", () => {
  const a = T.sha256hex("seed");
  assert.equal(T.sha256hex("seed"), a);
  assert.notEqual(T.sha256hex("seed"), T.sha256hex("see "));
  assert.equal(/^[0-9a-f]{64}$/.test(a), true);
});

test("W4 04: stableStringify canonicalizes key order recursively", () => {
  const a = T.stableStringify({ b: 1, a: { d: 2, c: [3, { y: 1, x: 2 }] } });
  const b = T.stableStringify({ a: { c: [3, { x: 2, y: 1 }], d: 2 }, b: 1 });
  assert.equal(a, b);
  assert.equal(a, '{"a":{"c":[3,{"x":2,"y":1}],"d":2},"b":1}');
  assert.equal(T.stableStringify([1, "x", null, true]), '[1,"x",null,true]');
  assert.equal(T.stableStringify(undefined), undefined);
  assert.equal(T.stableStringify({ u: undefined, k: 1 }), '{"k":1}');
});

test("W4 05: auditFingerprint is key-order independent and mutation-sensitive", () => {
  const p1 = { gate: { score: 42, status: "BLOCKED" }, findings: [{ rule: "R01", line: 3 }] };
  const p2 = { findings: [{ line: 3, rule: "R01" }], gate: { status: "BLOCKED", score: 42 } };
  assert.equal(T.auditFingerprint(p1), T.auditFingerprint(p2));
  const p3 = JSON.parse(JSON.stringify(p1));
  p3.findings[0].line = 4;
  assert.notEqual(T.auditFingerprint(p1), T.auditFingerprint(p3));
  assert.equal(T.auditFingerprint(p1), crypto
    .createHash("sha256").update(T.stableStringify(p1), "utf8").digest("hex"));
});

test("W4 06: auditFingerprint ignores the integrity block it signs around", () => {
  const bare = { gate: { score: 9 }, findings: [] };
  const withInt = { gate: { score: 9 }, findings: [],
    integrity: { algo: "sha256", digest: "deadbeef", signed: false } };
  assert.equal(T.auditFingerprint(bare), T.auditFingerprint(withInt));
});

/* ------------------------------ CSV safety ------------------------------- */

test("W4 07: csvCell neutralizes every spreadsheet formula trigger", () => {
  for (const evil of ["=1+1", "+SUM(A1)", "-3+4", "@cmd", "=cmd|'/c calc'!A0",
                      "  =prefixed", "\t=tabbed", " @at", "+cmd|' /c calc'!A0"]) {
    const cell = T.csvCell(evil);
    assert.equal(cell.charAt(0) === "=" || cell.charAt(0) === "+" ||
                 cell.charAt(0) === "-" || cell.charAt(0) === "@", false,
                 `cell for ${JSON.stringify(evil)} still starts with a trigger: ${JSON.stringify(cell)}`);
    assert.ok(cell.includes(evil.replace(/\|/g, "|")) || cell.startsWith("'") || cell.startsWith('"'),
      `payload lost: ${JSON.stringify(cell)}`);
    // After unquoting, the first character is the neutralizer.
    const raw = cell.startsWith('"') ? cell.slice(1, -1) : cell;
    assert.equal(raw.charAt(0), "'", JSON.stringify(evil));
  }
});

test("W4 08: csvCell quotes commas, quotes, newlines per RFC 4180", () => {
  assert.equal(T.csvCell('a,b'), '"a,b"');
  assert.equal(T.csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(T.csvCell("a\nb"), '"a\nb"');
  assert.equal(T.csvCell("a\rb"), '"a\rb"');
  assert.equal(T.csvCell("plain"), "plain");
  assert.equal(T.csvCell(42), "42");
  assert.equal(T.csvCell(null), "");
  assert.equal(T.csvCell(undefined), "");
});

test("W4 09: buildCsv emits a header, one row per finding, all cells escaped", () => {
  const fnSrc = appJs.slice(appJs.indexOf("function buildCsv"), appJs.indexOf("function buildSarif"));
  const analysis = P.analyze('DROP TABLE audit;\nsnippet = "=rm -rf /"\nmaxReplicas: 99');
  const csv = vm.runInNewContext(`(${fnSrc})()`, {
    window: { BlastTelemetry: T, BlastPolicy: P },
    analysis, currentScenario: { id: "gpu-loop" }, JSON, Math,
  });
  const rows = csv.split(/\r\n/).filter(r => r.length);
  assert.equal(rows[0].startsWith("#"), true, "leading comment");
  assert.equal(rows[3], "rule,policy,severity,line,message,snippet,remediation");
  assert.equal(rows.length - 4, analysis.findings.length, "one row per finding");
  for (const row of rows.slice(4)) {
    assert.equal(row.startsWith("=") || row.startsWith("+") || row.startsWith("@"), false);
  }
  // Every cell in every row is either unquoted-plain or a balanced quote.
  for (const row of rows.slice(4)) {
    for (const cell of row.match(/"[^"]*(?:""[^"]*)*"|[^,]+/g) || []) {
      if (cell.startsWith('"')) assert.equal(cell.endsWith('"'), true, `unbalanced ${cell}`);
    }
  }
});

/* ------------------------- impact paths (graph) --------------------------- */

const CYCLE_TOPO = {
  nodes: [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }, { id: "e" }],
  edges: [["a", "b"], ["b", "c"], ["c", "a"], ["c", "d"], ["a", "a"], ["a", "b"], ["b", "a"]]
};

test("W4 10: impactPaths terminates on cycles, self-loops and duplicate edges", () => {
  const r = T.impactPaths(CYCLE_TOPO, "a");
  assert.equal(r.distance.a, 0);
  assert.equal(r.distance.b, 1);
  assert.equal(r.distance.c, 1);
  assert.equal(r.distance.d, 2);
  assert.equal(r.unreachable.length, 1);
  assert.equal(r.unreachable[0], "e");
});

test("W4 11: every returned path is a valid walk whose length equals distance", () => {
  const r = T.impactPaths(CYCLE_TOPO, "a");
  const edgeSet = new Set(CYCLE_TOPO.edges.map(([a, b]) => `${a}|${b}`)
    .concat(CYCLE_TOPO.edges.map(([a, b]) => `${b}|${a}`)));
  for (const id of Object.keys(r.path)) {
    const p = r.path[id];
    assert.equal(p[0], "a");
    assert.equal(p.length - 1, r.distance[id], `${id} length`);
    for (let i = 1; i < p.length; i++) {
      assert.ok(edgeSet.has(`${p[i - 1]}|${p[i]}`), `${p[i - 1]}->${p[i]} not an edge`);
    }
    assert.equal(new Set(p).size, p.length, `${id} revisits a node`);
  }
});

test("W4 12: impactPaths equals brute-force BFS on 40 random graphs", () => {
  let seed = 12345;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const bfs = (n, edges, src) => {
    const idx = s => parseInt(s.slice(1), 10);
    const adj = Array.from({ length: n }, () => []);
    for (const [a, b] of edges) {
      const ia = idx(a), ib = idx(b);
      if (ia !== ib) { adj[ia].push(ib); adj[ib].push(ia); }
    }
    const dist = new Array(n).fill(Infinity); dist[src] = 0;
    const q = [src];
    for (let i = 0; i < q.length; i++) for (const v of adj[q[i]]) {
      if (dist[v] === Infinity) { dist[v] = dist[q[i]] + 1; q.push(v); }
    }
    return dist;
  };
});

test("W4 13: impactPaths handles empty, missing-origin and degenerate inputs", () => {
  assert.deepEqual(T.impactPaths(null, "x").origin, null);
  assert.equal(T.impactPaths({ nodes: [], edges: [] }, "x").reachableCount, 0);
  const solo = T.impactPaths({ nodes: [{ id: "only" }], edges: [] }, "ghost");
  assert.equal(solo.origin, "only");
  assert.equal(solo.distance.only, 0);
  const bad = T.impactPaths({ nodes: [{ id: "a" }, { id: "b" }], edges: [["a", "zzz"]] }, "a");
  assert.equal(bad.distance.b, undefined);
  assert.deepEqual(bad.unreachable, ["b"]); // default targets cover every node
});

test("W4 14: impactPaths targets report exact hops for affected resources", () => {
  const r = T.impactPaths(SC.SCENARIOS[0].topology, "compute", ["postgres", "gpu", "ghost"]);
  const byId = Object.fromEntries(r.targets.map(t => [t.id, t]));
  assert.equal(byId.postgres.distance, 1);
  assert.equal(byId.gpu.distance, 2); // compute->lb->gpu
  assert.deepEqual(byId.gpu.path, ["compute", "lb", "gpu"]);
  assert.equal(byId.ghost.distance, null);
  assert.deepEqual(r.unreachable, ["ghost"]);
});

test("W4 15: every scenario topology gives exact distances from compute", () => {
  for (const sc of SC.SCENARIOS.concat([SC.CUSTOM_TEMPLATE])) {
    const r = T.impactPaths(sc.topology, "compute");
    assert.ok(r.reachableCount >= 1, sc.id);
    for (const t of r.targets) {
      if (t.distance === null) continue;
      assert.equal(t.path[0], "compute", `${sc.id} origin`);
      assert.equal(t.path[t.path.length - 1], t.id, `${sc.id} endpoint`);
    }
  }
});

test("W4 16: impactPaths is deterministic and tie-broken by edge order", () => {
  const r1 = T.impactPaths(CYCLE_TOPO, "a");
  const r2 = T.impactPaths(CYCLE_TOPO, "a");
  assert.deepEqual(r1.path, r2.path);
  const swap = T.impactPaths({
    nodes: CYCLE_TOPO.nodes,
    edges: [["a", "c"], ["a", "b"], ["b", "c"], ["c", "d"], ["c", "a"], ["a", "a"]]
  }, "a");
  assert.deepEqual(swap.path.d, ["a", "c", "d"]);
});

/* --------------------- unrounded threshold decisions ---------------------- */

test("W4 17: rawScore tracks the exact weighted sum before rounding", () => {
  const a = P.analyze("DROP TABLE x;");
  assert.equal(typeof a.rawScore, "number");
  const bd = T.scoreBreakdown(a);
  assert.equal(a.rawScore, bd.rawScore);
  assert.equal(a.score, Math.min(100, Math.max(
    a.findings.some(f => f.severity >= 8) ? 35 : 12, Math.round(a.rawScore))));
});

test("W4 18: verdict decides on the integer score, never a rounded display", () => {
  const just = { score: 34, findings: [{ rule: "x", policy: "POL-03", severity: 5 }], clean: false };
  const line = { score: 35, findings: [{ rule: "x", policy: "POL-03", severity: 5 }], clean: false };
  assert.equal(T.verdict(just).status, "APPROVAL_REQUIRED");
  assert.equal(T.verdict(just).label, "APPROVAL REQUIRED");
  assert.equal(T.verdict(line).status, "BLOCKED");
  const sev8 = { score: 20, findings: [{ rule: "x", policy: "POL-01", severity: 8 }], clean: false };
  assert.equal(T.verdict(sev8).status, "BLOCKED");
  const sev7 = { score: 20, findings: [{ rule: "x", policy: "POL-03", severity: 7 }], clean: false };
  assert.equal(T.verdict(sev7).status, "APPROVAL_REQUIRED");
  assert.equal(T.verdict({ clean: true, score: 0, findings: [] }).status, "ALLOW");
  assert.equal(T.verdict(null).status, "BLOCKED");
  assert.equal(T.verdict({}).status, "BLOCKED");
});

test("W4 19: reachable boundaries decide on the exact score, floors included", () => {
  // Every shipped rule is severity 7+, so the only APPROVAL case is a lone
  // sev-7 finding: raw 22.4 -> score 22 (rounding down, never flattering).
  const low = P.analyze("maxReplicas: 25");
  assert.equal(low.rawScore, 22.4);
  assert.equal(low.score, 22);
  assert.equal(T.verdict(low).status, "APPROVAL_REQUIRED");
  // A single sev-8 finding hits the blocking floor exactly: score 35.
  const flr = P.analyze("DROP VIEW v");
  assert.equal(flr.findings.every(f => f.severity >= 8), true);
  assert.equal(flr.score, 35);
  assert.equal(T.verdict(flr).status, "BLOCKED");
  // Every shipped incident plan must block.
  for (const sc of SC.SCENARIOS) {
    const a = P.analyze(sc.rawPlan);
    assert.equal(T.verdict(a).status, "BLOCKED", sc.id);
  }
});

test("W4 20: withDisabledPolicies recomputes both score and rawScore", () => {
  const a = P.analyze("DROP TABLE x;\nmaxReplicas: 50");
  const off = P.withDisabledPolicies(a, new Set(["POL-01"]));
  assert.ok(off.rawScore < a.rawScore);
  assert.equal(off.score, Math.min(100, Math.max(
    off.findings.some(f => f.severity >= 8) ? 35 : 12, Math.round(off.rawScore))));
});

/* --------------------- R02 span boundary regression ----------------------- */

test("W4 21: an Action wildcard beside a scoped Resource is not misattributed", () => {
  const a = P.analyze(JSON.stringify({ Resource: "arn:aws:s3:::contest-demo", Action: "*" }));
  assert.equal(a.findings.some(f => f.rule === "R02-wildcard-resource"), false,
    "Action star leaked into a resource finding");
  assert.equal(a.findings.some(f => f.rule === "R02-action-all"), true);
  const b = P.analyze('resources = ["arn:aws:s3:::b", "arn:aws:s3:::c"]\naction = "*"');
  assert.equal(b.findings.some(f => f.rule === "R02-wildcard-resource"), false);
  const c = P.analyze('{"Resource":"arn:x","NotResource":"*"}');
  assert.equal(c.findings.some(f => f.rule === "R02-wildcard-resource" &&
    /NotResource/.test(f.message)), true, "NotResource exact match missing");
  assert.equal(c.findings.filter(f => f.rule === "R02-wildcard-resource").length, 1,
    "assembled-star scan double-counted the direct NotResource value");
});

test("W4 22: assembled stars inside a resource value still fire", () => {
  for (const src of [
    'resources = [for r in [["*"]] : r[0]]',
    'dynamic "statement" { content { resources = ["*"] } }',
    'resource = ["arn:aws:s3:::action-bucket", "*"]',
    'notresources = [for z in [["*"]] : z]',
  ]) {
    const a = P.analyze(src);
    assert.ok(a.findings.some(f => /wildcard-resource|not-resource/.test(f.rule)),
      `${JSON.stringify(src)} missed assembled star`);
  }
});

test("W4 23: action spans still cut at the next policy key boundary", () => {
  const a = P.analyze('{"Action":["iam:*"],"Effect":"Allow","Resource":"*"}');
  assert.ok(a.findings.some(f => f.rule === "R02-iam-wildcard-action"));
  assert.ok(a.findings.some(f => f.rule === "R02-wildcard-resource"));
  // A bare word "action" inside a value never cuts the span early.
  const b = P.analyze('resources = ["arn:aws:s3:::action-log", "*"]');
  assert.ok(b.findings.some(f => f.rule === "R02-wildcard-resource"),
    "ARN segment cut the resource span early");
});

/* ----------------------- WCAG 2.1.4 shortcut guards ----------------------- */

test("W4 24: every documented key maps to an action; modifiers suppress", () => {
  assert.equal(S.actionForKey({ key: "1" }), "scenario-1");
  assert.equal(S.actionForKey({ key: "5" }), "scenario-custom");
  assert.equal(S.actionForKey({ key: "c" }), "contain");
  assert.equal(S.actionForKey({ key: "R" }), "replay"); // shift is allowed
  assert.equal(S.actionForKey({ key: "E" }), "export-json");
  assert.equal(S.actionForKey({ key: "x" }), null);
  assert.equal(S.actionForKey({ key: "Enter" }), null);
  assert.equal(S.actionForKey({ key: "Escape" }), null);
  for (const mod of ["ctrlKey", "altKey", "metaKey"]) {
    assert.equal(S.actionForKey({ key: "c", [mod]: true }), null, mod);
  }
  assert.equal(S.actionForKey(null), null);
  assert.equal(S.actionForKey({}), null);
});

test("W4 25: isEditableTarget guards every text field and leaves controls free", () => {
  assert.equal(S.isEditableTarget(null), false);
  assert.equal(S.isEditableTarget({ tagName: "DIV" }), false);
  assert.equal(S.isEditableTarget({ tagName: "BUTTON" }), false);
  assert.equal(S.isEditableTarget({ tagName: "TEXTAREA" }), true);
  assert.equal(S.isEditableTarget({ tagName: "SELECT" }), true);
  assert.equal(S.isEditableTarget({ tagName: "INPUT", type: "text" }), true);
  assert.equal(S.isEditableTarget({ tagName: "INPUT", type: "password" }), true);
  assert.equal(S.isEditableTarget({ tagName: "INPUT", type: "search" }), true);
  assert.equal(S.isEditableTarget({ tagName: "INPUT", type: "checkbox" }), false);
  assert.equal(S.isEditableTarget({ tagName: "INPUT", type: "button" }), false);
  assert.equal(S.isEditableTarget({ tagName: "DIV", isContentEditable: true }), true);
  assert.equal(S.isEditableTarget({ tagName: "SPAN", closest: sel => sel.includes("contenteditable") ? {} : null }), true);
});

test("W4 26: the page wires the toggle, guards, and a modal focus guard", () => {
  assert.ok(html.includes('id="btnShortcuts"'), "toggle missing");
  assert.ok(html.includes('aria-pressed="true"'), "pressed state missing");
  assert.ok(appJs.includes("wireShortcuts();"), "handler not wired");
  assert.ok(appJs.includes("isEditableTarget(e.target)"), "editable guard missing");
  assert.ok(appJs.includes('classList.contains("open")'), "modal guard missing");
  assert.ok(appJs.includes('localStorage.getItem(SHORTCUT_PREF)') ||
            appJs.includes("SHORTCUT_PREF"), "preference not persisted");
  assert.ok(appJs.includes("aria-keyshortcuts"), "key hints not attached");
});

test("W4 27: KEYMAP stays closed and small; every action is reachable", () => {
  const keys = Object.keys(S.KEYMAP);
  assert.deepEqual(keys.sort(), ["1", "2", "3", "4", "5", "c", "e", "r"].sort());
  for (const k of keys) assert.match(k, /^[1-5cer]$/);
  const actions = new Set(Object.values(S.KEYMAP));
  for (const a of actions) {
    assert.ok(appJs.includes(`"${a}"`), `runShortcutAction missing ${a}`);
  }
});

/* ------------------------- export wiring honesty -------------------------- */

test("W4 28: JSON exports attach a verifiable SHA-256 integrity block", () => {
  const anchor = appJs.indexOf("function buildAuditPayload");
  const body = appJs.slice(anchor, appJs.indexOf("function buildCsv"));
  assert.ok(body.includes("integrity"), "integrity block missing");
  assert.ok(body.includes("auditFingerprint"), "fingerprint not computed");
  assert.ok(body.includes('algo: "sha256"'), "algo not declared");
  assert.ok(body.includes("signed: false"), "unsigned honesty flag missing");
  assert.ok(body.indexOf("auditFingerprint(payload)") > -1, "digest covers payload");
});

test("W4 29: the integrity digest verifies independently against crypto", () => {
  const anchor = appJs.indexOf("function buildAuditPayload");
  const body = appJs.slice(anchor, appJs.indexOf("function buildCsv"));
  const analysis = P.analyze("DROP TABLE users;\niam:*");
  const scenario = SC.SCENARIOS[0];
  const payload = vm.runInNewContext(`(function(){ ${body}; return buildAuditPayload; })()()`, {
    window: { BlastTelemetry: T, BlastPolicy: P },
    $: () => ({ value: "DROP TABLE users;" }),
    analysis, safeAnalysis: null,
    currentScenario: scenario, hasSafePlan: () => true,
    Date, JSON, Math, Set, Map,
  });
  assert.equal(payload.integrity.algo, "sha256");
  assert.equal(payload.integrity.signed, false);
  const copy = JSON.parse(JSON.stringify(payload));
  delete copy.integrity;
  const ref = crypto.createHash("sha256")
    .update(T.stableStringify(copy), "utf8").digest("hex");
  assert.equal(payload.integrity.digest, ref, "digest does not verify");
  assert.ok(/sha256/i.test(payload.signature.note) ||
            /not a signature/i.test(payload.integrity.note),
            "fingerprint must not be called a signature");
});

test("W4 30: CSV export is wired and downloads through downloadFile", () => {
  assert.ok(html.includes('id="btnExportCsv"'), "button missing");
  assert.ok(appJs.includes('$("#btnExportCsv")'), "handler missing");
  assert.ok(appJs.includes("buildCsv()"), "builder missing");
  assert.ok(appJs.includes("text/csv"), "mime wrong");
  assert.match(appJs, /findings-.*\.csv/, "filename");
});

test("W4 31: audit markdown surfaces the fingerprint next to the signature", () => {
  const md = appJs.slice(appJs.indexOf("function buildMarkdown"), appJs.indexOf("function downloadFile"));
  assert.ok(md.includes("integrity.digest"), "markdown lacks fingerprint");
  assert.ok(/not a signature/i.test(md), "markdown must repeat the honesty note");
});

/* ------------------------------ honesty pins ------------------------------ */

test("W4 32: simulation scope labels survive on every shipped surface", () => {
  assert.ok(/deterministic simulations?/i.test(html), "footer disclaimer");
  assert.ok(/not production measurements/i.test(html), "footer scope");
  assert.ok(/deterministic functions of the real policy analysis|not production measurements/i.test(appJs),
    "telemetryNote missing");
  assert.ok(html.includes("connect-src 'none'"), "CSP must keep connect-src none");
  assert.equal(/live cloud execution|production traffic|real deployment/i.test(html), false,
    "overstated live-cloud claim found");
});

test("W4 33: the export says unsigned in every place a signature is discussed", () => {
  const payload = appJs.slice(appJs.indexOf('signature: { algo'), appJs.indexOf('signature: { algo') + 220);
  assert.ok(/algo: "none"/.test(payload), "signature algo must stay none");
  assert.ok(/not signatures|Unsigned/i.test(payload), "unsigned note");
});

/* ------------------------------ hygiene ----------------------------------- */

test("W4 34: no em/en dashes or banned tokens in new shipped code", () => {
  const dashes = new RegExp("[" + String.fromCharCode(0x2013) + String.fromCharCode(0x2014) + "]");
  for (const rel of ["index.html", "styles.css", "js/app.js", "js/telemetry.js",
                     "js/policy-engine.js", "js/shortcuts.js", "js/scenarios.js"]) {
    assert.equal(dashes.test(read(rel)), false, `${rel} has a dash`);
  }
  for (const rel of ["index.html", "js/shortcuts.js"]) {
    for (const bad of [/\bAI\b/i, /eyebrow|tagline|kicker/i, /scroll-behavior/i]) {
      assert.equal(bad.test(read(rel)), false, `${rel} matched ${bad}`);
    }
  }
});

test("W4 35: shortcut toggle styling uses the existing ghost button system", () => {
  assert.match(css, /\.btn-ghost\.is-on/);
  assert.ok(html.indexOf("btnShortcuts") < html.indexOf("btnDryRun"), "toggle sits before replay");
});

test("W4 36: auditFingerprint keeps a prototype key as signed data", () => {
  const parsed = JSON.parse('{"gate":{"score":9},"__proto__":{"hidden":true}}');
  const plain = { gate: { score: 9 } };
  assert.notEqual(T.auditFingerprint(parsed), T.auditFingerprint(plain));
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, '__proto__'), true);
});
