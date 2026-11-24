"use strict";
// Wave 8 lane C: containment lab UI contract. Static markup, wiring, safe DOM
// rendering, CSP/network hygiene and stylesheet coverage.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(ROOT, rel), "utf8");
const html = read("index.html");
const css = read("styles.css");
const uiJs = read("js/remediate-ui.js");
const labJs = read("js/remediate-lab.js");

const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(read("js/policy-engine.js"), ctx);
globalThis.BlastPolicy = ctx.window.BlastPolicy;
globalThis.BlastTelemetry = require("../js/telemetry.js");
const R = require("../js/remediate-lab.js");

function ids() { return [...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]); }
const IDSET = new Set(ids());

/* ----------------------------- markup surface ---------------------------- */

test("RU 01: containment lab section exists with labelled heading", () => {
  assert.match(html, /<section class="panel panel-wide" id="containmentLab" aria-labelledby="hLab">/);
  assert.match(html, /<h2 id="hLab">/);
});

test("RU 02: self-test panel exists with labelled heading", () => {
  assert.match(html, /<section class="panel panel-wide" id="selfTestPanel" aria-labelledby="hSelfTest">/);
  assert.match(html, /<h2 id="hSelfTest">/);
});

for (const id of ["labPresets", "labGuards", "labTable", "labTableBody", "labDetail",
                  "labCuts", "labSvg", "labNote", "labSummary", "briefDigest",
                  "briefVerifyOut", "selfTestList", "selfTestCount", "containmentLab",
                  "selfTestPanel", "lblLabPreset", "lblLabGuard"]) {
  test(`RU 03-${id}: element id present`, () => assert.ok(IDSET.has(id), `missing #${id}`));
}

test("RU 04: lab container ids are unique within the document", () => {
  const list = ids();
  assert.equal(new Set(list).size, list.length);
});

test("RU 05: chip groups are ARIA-grouped to real labels", () => {
  assert.match(html, /id="labPresets" role="group" aria-labelledby="lblLabPreset"/);
  assert.match(html, /id="labGuards" role="group" aria-labelledby="lblLabGuard"/);
  assert.ok(IDSET.has("lblLabPreset") && IDSET.has("lblLabGuard"));
});

test("RU 06: propagation svg is labelled and live regions announce", () => {
  assert.match(html, /<svg class="lab-svg" id="labSvg"[^>]*role="group" aria-label="[^"]+"/);
  assert.match(html, /id="labNote" aria-live="polite"/);
  assert.match(html, /id="briefVerifyOut" aria-live="polite"/);
  assert.match(html, /id="selfTestCount" aria-live="polite"/);
});

test("RU 07: comparator table has the seven promised columns", () => {
  const head = html.match(/<table class="lab-table"[\s\S]*?<\/thead>/)[0];
  for (const col of ["Guardrail", "Gate", "Score", "Reached", "Reduced", "Crown", "Escalation"]) {
    assert.ok(head.includes(`<th>${col}</th>`), col);
  }
});

test("RU 08: svg legend explains hit/protected/untouched/crown/cut", () => {
  for (const t of ["In blast radius", "Protected", "Untouched", "Crown jewel", "Severed edge"]) {
    assert.ok(html.includes(t), t);
  }
});

test("RU 09: honesty note states edges are modeled, digest is unkeyed", () => {
  assert.match(html, /deterministic edge-severance set/);
  assert.match(html, /unkeyed tamper-detection checksum, not a signature/);
  assert.match(html, /#brz=/);
});

test("RU 10: self-test panel explains what it proves", () => {
  assert.match(html, /cycle-safe BFS reachability/);
  assert.match(html, /minimum-cut non-worsening/);
  assert.match(html, /fail-closed gate determinism/);
  assert.match(html, /CSV escaping/);
  assert.match(html, /tamper detection/);
  assert.match(html, /FIPS 180-4/);
});

/* ----------------------------- wiring ------------------------------------ */

for (const id of ["btnBriefJson", "btnBriefCsv", "btnBriefMd", "btnBriefVerify",
                  "btnBriefTamper", "btnBookmark", "btnSelfTests"]) {
  test(`RU 11-${id}: button exists in markup and is bound in remediate-ui.js`, () => {
    assert.ok(IDSET.has(id), `missing #${id}`);
    assert.ok(uiJs.includes(`"#${id}"`), `#${id} not bound`);
  });
}

test("RU 12: ui module renders presets from BlastRemediate data, not literals", () => {
  assert.ok(uiJs.includes("R.PRESETS"));
  assert.ok(uiJs.includes("R.GUARDRAILS"));
  assert.ok(!/id="iam-wildcard"/.test(html), "preset ids must not be hardcoded in html");
});

test("RU 13: ui module calls every lab API it needs", () => {
  for (const fn of ["compare", "preset", "guardrail", "layoutGraph", "severedSet",
                    "reachFrom", "briefPayload", "briefCsv", "briefMarkdown",
                    "verifyBrief", "encodeBookmark", "decodeBookmark", "selfTests"]) {
    assert.ok(uiJs.includes(`R.${fn}`) || uiJs.includes(`.${fn}(`), fn);
  }
});

test("RU 14: every new id referenced by remediate-ui.js exists in markup", () => {
  for (const m of uiJs.matchAll(/\$\("#([A-Za-z]+)"\)/g)) {
    assert.ok(IDSET.has(m[1]), `#${m[1]} missing from index.html`);
  }
});

test("RU 15: preset and guardrail chips respond to clicks", () => {
  assert.ok(uiJs.includes("selectPreset"));
  assert.ok(uiJs.includes("selectGuard"));
  assert.ok(uiJs.includes("aria-pressed"));
});

test("RU 16: svg render marks severed edges and crown jewels", () => {
  assert.ok(uiJs.includes("is-cut"));
  assert.ok(uiJs.includes("lab-cutmark"));
  assert.ok(uiJs.includes("lab-crown"));
  assert.ok(uiJs.includes("is-hit"));
  assert.ok(uiJs.includes("is-contained"));
});

test("RU 17: comparator rows become keyboard-selectable guardrail picks", () => {
  assert.ok(uiJs.includes("selectGuard(m.guardId)"));
  assert.ok(/role", "button"|setAttribute\("role", "button"\)|"role", "button"|role",\s*"button"/.test(uiJs) || uiJs.includes('"button"'));
  assert.ok(uiJs.includes("Enter") && uiJs.includes("keydown"));
});

/* ----------------------------- DOM runtime smoke ------------------------- */

function makeEl(tag) {
  const listeners = {};
  const el = {
    tagName: (tag || "div").toUpperCase(), id: "", value: "", textContent: "",
    innerHTML: "", style: {}, children: [], attributes: {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, f) { if (f === undefined) f = !this._s.has(c); f ? this._s.add(c) : this._s.delete(c); },
      contains(c) { return this._s.has(c); }
    },
    set className(v) { this._cn = v; }, get className() { return this._cn || ""; },
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    dispatch(ev, extra) { for (const fn of listeners[ev] || []) fn(Object.assign({ type: ev, target: el, preventDefault() {} }, extra || {})); },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get firstChild() { return this.children[0] || null; },
    remove() {},
    querySelectorAll() { return []; },
    querySelector() { return null; },
    closest() { return null; },
    getBoundingClientRect() { return { width: 600, height: 140 }; }
  };
  return el;
}

test("RU 18: remediate-ui boots against the lab markup without throwing", () => {
  const byId = new Map();
  for (const id of ids()) {
    const el = makeEl(id === "labSvg" ? "svg" : "div");
    el.id = id;
    byId.set(id, el);
  }
  const doc = {
    readyState: "complete",
    body: makeEl("body"),
    getElementById: id => byId.get(id) || null,
    createElement: tag => makeEl(tag),
    createElementNS: (_ns, tag) => makeEl(tag),
    querySelector(sel) {
      const id = sel.match(/^#([A-Za-z]+)$/);
      return id ? byId.get(id[1]) || null : null;
    },
    querySelectorAll() { return []; },
    addEventListener() {}
  };
  const sandbox = {
    window: { addEventListener() {}, location: { hash: "", href: "http://x/" } },
    document: doc, console, Math, Number, Object, String, Array, JSON, Date, Set, Map, Promise,
    setTimeout, clearTimeout, Buffer, TextEncoder, TextDecoder,
    Blob: function () {}, URL: { createObjectURL() { return "blob:x"; }, revokeObjectURL() {} },
    navigator: { clipboard: { writeText() { return Promise.resolve(); } } },
    history: { replaceState() {} },
    location: { hash: "", href: "http://x/", }
  };
  sandbox.globalThis = sandbox;
  sandbox.window.document = doc;
  vm.createContext(sandbox);
  for (const rel of ["js/policy-engine.js", "js/telemetry.js", "js/remediate-lab.js", "js/remediate-ui.js"]) {
    vm.runInContext(read(rel), sandbox, { filename: rel });
  }
  assert.ok(sandbox.window.BlastRemediate, "lab module loaded");
  // Boot ran without throwing; preset chips were rendered into labPresets.
  const presets = byId.get("labPresets");
  assert.equal(presets.children.length, 4, "4 preset chips rendered");
  const guards = byId.get("labGuards");
  assert.equal(guards.children.length, 5, "5 guardrail chips rendered");
  const rows = byId.get("labTableBody").children.length;
  assert.equal(rows, 6, "6 comparator rows");
  const svg = byId.get("labSvg");
  assert.ok(svg.children.length > 20, "svg populated");
  const digest = byId.get("briefDigest").textContent;
  assert.match(digest, /^sha256 [0-9a-f]{64}$/, digest);
});

test("RU 19: clicking a guardrail chip re-renders the selected state", () => {
  const byId = new Map();
  for (const id of ids()) {
    const el = makeEl(id === "labSvg" ? "svg" : "div");
    el.id = id;
    byId.set(id, el);
  }
  const doc = {
    readyState: "complete",
    body: makeEl("body"),
    getElementById: id => byId.get(id) || null,
    createElement: tag => makeEl(tag),
    createElementNS: (_ns, tag) => makeEl(tag),
    querySelector(sel) {
      const m = sel.match(/^#([A-Za-z]+)$/);
      return m ? byId.get(m[1]) || null : null;
    },
    querySelectorAll() { return []; },
    addEventListener() {}
  };
  const sandbox = {
    window: { addEventListener() {}, location: { hash: "", href: "http://x/" } },
    document: doc, console, Math, Number, Object, String, Array, JSON, Date, Set, Map, Promise,
    setTimeout, clearTimeout, Buffer, TextEncoder, TextDecoder,
    Blob: function () {}, URL: { createObjectURL() { return "blob:x"; }, revokeObjectURL() {} },
    navigator: { clipboard: { writeText() { return Promise.resolve(); } } },
    history: { replaceState() {} },
    location: { hash: "", href: "http://x/" }
  };
  sandbox.globalThis = sandbox;
  sandbox.window.document = doc;
  vm.createContext(sandbox);
  for (const rel of ["js/policy-engine.js", "js/telemetry.js", "js/remediate-lab.js", "js/remediate-ui.js"]) {
    vm.runInContext(read(rel), sandbox, { filename: rel });
  }
  const chip = byId.get("labGuards").children.find(c => c.attributes["data-id"] === "canary-5");
  chip.dispatch("click");
  const on = byId.get("labGuards").children.filter(c => c.attributes["aria-pressed"] === "true");
  assert.equal(on.length, 1);
  assert.equal(on[0].attributes["data-id"], "canary-5");
  // Table marks the same row selected.
  const rows = byId.get("labTableBody").children;
  const sel = rows.filter(r => (r._cn || "").includes("is-selected"));
  assert.equal(sel.length, 1);
  assert.equal(sel[0].attributes["data-id"], "canary-5");
});

/* ----------------------------- safe rendering ---------------------------- */

test("RU 20: ui module never writes user data through innerHTML", () => {
  const lines = uiJs.split("\n").filter(l => /innerHTML/.test(l) && !/innerHTML = ""/.test(l));
  assert.equal(lines.length, 0, lines.join("\n"));
});

test("RU 21: all dynamic strings reach the DOM via textContent or escapeHtml", () => {
  assert.ok(/function el\([^)]*\)[\s\S]*?textContent/.test(uiJs));
  assert.ok(uiJs.includes("function escapeHtml"));
  assert.equal(/\.innerHTML \+=/.test(uiJs), false);
});

test("RU 22: preset data contains no markup that could inject nodes", () => {
  for (const p of R.PRESETS) {
    for (const s of [p.title, p.short, p.summary, p.subtitle]) {
      assert.equal(/<script|<img|<svg onload|javascript:/i.test(s), false, s);
    }
    for (const g of R.GUARDRAILS) {
      assert.equal(/<script|javascript:/i.test(p.plans[g.id]), false);
    }
  }
});

test("RU 23: plan strings stay ASCII-printable for safe mono rendering", () => {
  for (const p of R.PRESETS) {
    for (const g of R.GUARD_IDS.concat("baseline")) {
      assert.match(p.plans[g], /^[\x0a\x20-\x7e]+$/, `${p.id}/${g}`);
    }
  }
});

/* ----------------------------- style + offline hygiene ------------------- */

test("RU 24: stylesheet covers every new lab class", () => {
  for (const cls of ["lab-grid", "lab-pickers", "lab-chip", "lab-svg", "lab-edge",
                     "lab-cutmark", "lab-node", "lab-crown", "lab-table", "lab-verdict",
                     "lab-num", "lab-detail", "lab-cuts", "lab-cut", "brief-row",
                     "brief-digest", "brief-verify-out", "selftest-count",
                     "selftest-list", "selftest-row", "selftest-mark", "selftest-name",
                     "selftest-detail", "panel-wide", "is-contained", "is-hit",
                     "is-selected", "lab-summary"]) {
    assert.ok(css.includes("." + cls) || css.includes("." + cls + " ") || css.includes("." + cls + ",") ||
              css.includes("." + cls + "{") || css.includes("." + cls + ":") ||
              css.includes("." + cls + "."), `.${cls} not styled`);
  }
});

test("RU 25: stylesheet has mobile rules for the new layout", () => {
  assert.match(css, /@media \(max-width: 1080px\)[\s\S]*?\.lab-grid,\s*\.lab-pickers/);
  assert.match(css, /@media \(max-width: 640px\)[\s\S]*?\.lab-table/);
});

test("RU 26: legend uses existing palette tokens, not raw hex sprawl", () => {
  const labCss = css.slice(css.indexOf("/* ---------- Containment lab"));
  const hexes = labCss.match(/#[0-9a-fA-F]{3,8}\b/g) || [];
  assert.ok(hexes.length <= 8, `too many raw hex colors: ${hexes.join(",")}`);
});

test("RU 27: no new element introduces an external resource", () => {
  const labHtml = html.slice(html.indexOf('id="containmentLab"'));
  assert.equal(/(src|href)="https?:/i.test(labHtml), false);
  assert.equal(/<link|<img|<iframe|<audio|<video|<source/i.test(labHtml), false);
});

test("RU 28: lab modules add no network surface", () => {
  for (const src of [uiJs, labJs]) {
    assert.equal(/fetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/m.test(src), false);
    // The only URL allowed in source is the SVG namespace constant.
    const stripped = src.split("http://www.w3.org/2000/svg").join("");
    assert.equal(/https?:\/\//.test(stripped), false);
  }
});

test("RU 29: lab modules add no timer or randomness", () => {
  assert.equal(/Math\.random|crypto\.randomUUID/.test(labJs), false);
  assert.equal(/setInterval/.test(uiJs), false);
});

test("RU 30: remediate-lab parses in strict mode and exposes its API", () => {
  assert.match(labJs, /"use strict"/);
  for (const fn of ["compare", "metricsFor", "reachFrom", "minCut", "layoutGraph",
                    "severedSet", "briefPayload", "briefCsv", "briefMarkdown",
                    "verifyBrief", "encodeBookmark", "decodeBookmark",
                    "selfTests", "edgesOf", "crownIds", "cutRecommendations",
                    "shortestEscalation", "reductionPct", "preset", "guardrail",
                    "edgeKey", "b64urlEncode", "b64urlDecode"]) {
    assert.equal(typeof R[fn], "function", fn);
  }
  for (const c of ["PRESETS", "GUARDRAILS", "GUARD_IDS"]) assert.ok(Array.isArray(R[c]), c);
});
