/*
 * BlastRadius Zero - Containment lab controller.
 *
 * Wires the change-safety comparator panel: incident presets, the five
 * deterministic containment guardrails, the propagation graph with cut-set
 * highlights, the checksummed brief exports with verify/tamper replay, the
 * URL-hash bookmark and the in-page self-test runner. All data comes from
 * BlastRemediate; every string reaches the page through textContent or
 * escapeHtml. Nothing executes, nothing leaves the page.
 */
(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }
  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function toast(msg, variant) {
    const stack = $("#toastStack");
    if (!stack) return;
    while (stack.children.length >= 2) stack.removeChild(stack.firstChild);
    const t = el("div", "toast" + (variant ? " " + variant : ""), msg);
    stack.appendChild(t);
    setTimeout(() => {
      t.style.opacity = "0";
      t.style.transform = "translateY(6px)";
      t.style.transition = ".22s";
      setTimeout(() => t.remove(), 240);
    }, 2200);
  }
  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1200);
    toast(`Downloaded ${filename}`, "success");
  }

  let R = null;
  let selPreset = "iam-wildcard";
  let selGuard = "zero-blast";
  let lastBrief = null;

  /* ---- Preset + guardrail pickers ------------------------------------- */
  function renderPickers() {
    const presets = $("#labPresets");
    if (presets) {
      clear(presets);
      for (const p of R.PRESETS) {
        const b = el("button", "chip lab-chip" + (p.id === selPreset ? " is-on" : ""), p.short);
        b.type = "button";
        b.title = p.title;
        b.setAttribute("aria-pressed", p.id === selPreset ? "true" : "false");
        b.setAttribute("data-id", p.id);
        b.addEventListener("click", () => selectPreset(p.id));
        presets.appendChild(b);
      }
    }
    const guards = $("#labGuards");
    if (guards) {
      clear(guards);
      for (const g of R.GUARDRAILS.filter(x => x.id !== "baseline")) {
        const b = el("button", "chip lab-chip" + (g.id === selGuard ? " is-on" : ""), g.short);
        b.type = "button";
        b.title = g.name + " - " + g.desc;
        b.setAttribute("aria-pressed", g.id === selGuard ? "true" : "false");
        b.setAttribute("data-id", g.id);
        b.addEventListener("click", () => selectGuard(g.id));
        guards.appendChild(b);
      }
    }
  }

  function selectPreset(id) {
    selPreset = id;
    renderAll();
  }
  function selectGuard(id) {
    selGuard = id;
    renderAll();
  }

  /* ---- Comparator table ------------------------------------------------ */
  const VERDICT_CLS = { ALLOW: "allow", APPROVAL_REQUIRED: "approval", BLOCKED: "block" };

  function renderTable(cmp) {
    const body = $("#labTableBody");
    if (!body) return;
    clear(body);
    const rows = [cmp.baseline].concat(cmp.guardrails);
    for (const m of rows) {
      const tr = el("tr", m.guardId === selGuard ? "is-selected" : "");
      tr.setAttribute("data-id", m.guardId);
      const nameTd = el("td", "lab-name");
      nameTd.appendChild(el("span", "lab-gname", m.name));
      if (m.guardId !== "baseline") {
        const g = R.guardrail(m.guardId);
        nameTd.appendChild(el("span", "lab-gdesc", g.desc));
      }
      tr.appendChild(nameTd);
      const vtd = el("td");
      vtd.appendChild(el("span", "lab-verdict " + VERDICT_CLS[m.verdict], m.verdict === "APPROVAL_REQUIRED" ? "APPROVAL" : m.verdict));
      tr.appendChild(vtd);
      tr.appendChild(el("td", "lab-num", m.score));
      tr.appendChild(el("td", "lab-num", m.reachableCount + "/" + m.baselineCount));
      const redTd = el("td", "lab-num lab-red" + (m.blastReductionPct > 0 ? " is-good" : ""));
      redTd.textContent = m.guardId === "baseline" ? "-" : m.blastReductionPct + "%";
      tr.appendChild(redTd);
      const crownTd = el("td", "lab-num" + (m.crownExposedCount ? " is-bad" : " is-good"));
      crownTd.textContent = m.crownExposedCount + "/" + m.crownTotal;
      crownTd.title = m.crownExposedIds.length ? "Exposed: " + m.crownExposedIds.join(", ") : "No crown jewel reachable";
      tr.appendChild(crownTd);
      tr.appendChild(el("td", "lab-num", m.shortestEscalation === null ? "isolated" : m.shortestEscalation + " hops"));
      tr.addEventListener("click", () => { if (m.guardId !== "baseline") selectGuard(m.guardId); });
      if (m.guardId !== "baseline") {
        tr.setAttribute("role", "button");
        tr.tabIndex = 0;
        tr.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectGuard(m.guardId); } });
      }
      body.appendChild(tr);
    }
  }

  /* ---- Selected guardrail detail + min-cut recommendations ------------- */
  function renderDetail(cmp) {
    const detail = $("#labDetail");
    if (!detail) return;
    clear(detail);
    const m = cmp.rows[selGuard];
    const g = R.guardrail(selGuard);
    detail.appendChild(el("p", "lab-detail-desc", g.desc));
    const dl = el("dl", "rd-grid lab-facts");
    const facts = [
      ["Gate verdict", m.verdictLabel + " (score " + m.score + ")"],
      ["Blast-radius reduction", m.blastReductionPct + "% vs baseline (" + m.reachableCount + " of " + m.baselineCount + " assets still reached)"],
      ["Crown jewels exposed", m.crownExposedCount === 0 ? "none of " + m.crownTotal : m.crownExposedCount + " of " + m.crownTotal + ": " + m.crownExposedIds.join(", ")],
      ["Shortest escalation path", m.shortestEscalation === null ? "no crown jewel reachable" : m.shortestEscalation + " hops from the change"],
      ["Edges severed", m.severedEdgeIds.length ? m.severedEdgeIds.join(", ") : "none"]
    ];
    for (const [k, val] of facts) {
      dl.appendChild(el("dt", null, k));
      dl.appendChild(el("dd", null, val));
    }
    detail.appendChild(dl);

    const marginHead = el("h3", "margin-head", "Cascade isolation margins");
    detail.appendChild(marginHead);
    const marginList = el("div", "margin-list");
    for (const margin of m.cascadeMargins || []) {
      const row = el("div", "margin-row" + (margin.exposed ? margin.isolationCost === 1 ? " is-fragile" : " is-exposed" : " is-isolated"));
      const name = el("span", "margin-target", margin.id);
      const cost = el("span", "margin-cost", margin.exposed
        ? margin.isolationCost === null ? "no severable cut" : margin.isolationCost + " edge" + (margin.isolationCost === 1 ? "" : "s") + " to isolate (guardrail-severable only)"
        : "already isolated");
      const edges = el("code", "margin-edges", margin.exposed
        ? margin.cutEdges.join(" + ")
        : "no live path under " + g.short);
      row.appendChild(name);
      row.appendChild(cost);
      row.appendChild(edges);
      marginList.appendChild(row);
    }
    detail.appendChild(marginList);

    const cuts = $("#labCuts");
    if (cuts) {
      clear(cuts);
      if (m.recommendations.length === 0) {
        cuts.appendChild(el("p", "lab-cuts-empty", "No further edge removal reduces this blast radius."));
      } else {
        m.recommendations.forEach((r, i) => {
          const card = el("div", "lab-cut");
          card.appendChild(el("span", "lab-cut-rank", "#" + (i + 1)));
          const mid = el("div", "lab-cut-body");
          mid.appendChild(el("code", "lab-cut-edges", r.edges.join(" + ")));
          mid.appendChild(el("span", "lab-cut-effect",
            (r.crownDelta ? "protects " + r.crownDelta + " crown jewel" + (r.crownDelta === 1 ? "" : "s") + ", " : "") +
            "removes " + r.reachDrop + " asset" + (r.reachDrop === 1 ? "" : "s") +
            " (" + r.reachAfter + " left, " + r.crownAfter + " crown exposed)"));
          card.appendChild(mid);
          cuts.appendChild(card);
        });
      }
    }
  }

  /* ---- Propagation SVG -------------------------------------------------- */
  const SVGNS = "http://www.w3.org/2000/svg";

  function renderSvg(cmp) {
    const host = $("#labSvg");
    if (!host) return;
    const p = R.preset(selPreset);
    const layout = R.layoutGraph(p);
    const severed = R.severedSet(p, selGuard);
    const { reached } = R.reachFrom(p, severed);
    const baseReach = R.reachFrom(p, R.severedSet(p, "baseline")).reached;

    host.setAttribute("viewBox", layout.viewBox);
    host.textContent = "";

    const mk = (tag, attrs, text) => {
      const n = document.createElementNS(SVGNS, tag);
      for (const k in attrs) n.setAttribute(k, attrs[k]);
      if (text !== undefined) n.textContent = text;
      return n;
    };

    const nodePos = {};
    for (const n of layout.nodes) nodePos[n.id] = n;

    for (const e of layout.edges) {
      const na = nodePos[e.a], nb = nodePos[e.b];
      if (!na || !nb) continue;
      const x1 = na.x + (nb.depth > na.depth ? layout.w : layout.w / 2);
      const y1 = na.y + layout.h / 2;
      const x2 = nb.depth > na.depth ? nb.x : nb.x + layout.w / 2;
      const y2 = nb.y + layout.h / 2;
      const cut = severed.has(e.key);
      const live = reached.has(e.a) && reached.has(e.b);
      const line = mk("line", {
        class: "lab-edge" + (cut ? " is-cut" : live ? " is-live" : ""),
        x1, y1, x2, y2
      });
      host.appendChild(line);
      if (cut) {
        const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
        host.appendChild(mk("circle", { class: "lab-cutmark", cx: mx, cy: my, r: 7 }));
        host.appendChild(mk("text", { class: "lab-cutmark-x", x: mx, y: my + 3.4, "text-anchor": "middle" }, "×"));
      }
    }

    for (const n of layout.nodes) {
      const isOrigin = n.id === p.origin;
      const live = reached.has(n.id) || isOrigin;
      const protectedNode = !live && baseReach.has(n.id);
      const cls = "lab-node" + (isOrigin ? " is-origin" : live ? " is-hit" : protectedNode ? " is-contained" : "");
      const g = mk("g", { class: cls, "data-id": n.id });
      if (n.crown) {
        const cx = n.x + layout.w - 14, cy = n.y - 7;
        g.appendChild(mk("polygon", {
          class: "lab-crown",
          points: `${cx},${cy - 6} ${cx + 6},${cy} ${cx},${cy + 6} ${cx - 6},${cy}`
        }));
      }
      g.appendChild(mk("rect", { class: "node-box", x: n.x, y: n.y, width: layout.w, height: layout.h, rx: 9 }));
      g.appendChild(mk("circle", { class: "node-dot", cx: n.x + 13, cy: n.y + 14, r: 4.5 }));
      g.appendChild(mk("text", { class: "node-label", x: n.x + 25, y: n.y + 18 }, n.label));
      g.appendChild(mk("text", { class: "node-sub", x: n.x + 25, y: n.y + 33 }, n.sub.length > 18 ? n.sub.slice(0, 17) + "…" : n.sub));
      const label = n.label + ": " + (isOrigin ? "the proposed change" : live ? "in the blast radius" : protectedNode ? "protected by " + R.guardrail(selGuard).short : "untouched") + (n.crown ? " (crown jewel)" : "");
      g.appendChild(mk("title", {}, label));
      host.appendChild(g);
    }

    const note = $("#labNote");
    if (note) {
      const m = cmp.rows[selGuard];
      note.textContent = m.severedEdgeIds.length
        ? `${R.guardrail(selGuard).short} severs ${m.severedEdgeIds.length} edge${m.severedEdgeIds.length === 1 ? "" : "s"}: ${m.reachableCount} of ${m.baselineCount} assets remain in the blast radius, ${m.crownExposedCount} crown jewel${m.crownExposedCount === 1 ? "" : "s"} exposed.`
        : `Baseline: all ${m.baselineCount} assets in the blast radius, ${m.crownExposedCount} crown jewels exposed.`;
    }
  }

  /* ---- Brief exports: checksum, verify, tamper replay, bookmark -------- */
  function briefNow() { return new Date().toISOString(); }

  function renderDigest() {
    const el2 = $("#briefDigest");
    if (!el2) return;
    lastBrief = R.briefPayload(selPreset, selGuard, briefNow());
    el2.textContent = "sha256 " + lastBrief.integrity.digest;
  }

  function wireBrief() {
    const bind = (id, fn) => { const b = $(id); if (b) b.addEventListener("click", fn); };
    bind("#btnBriefJson", () =>
      downloadFile(`brz-brief-${selPreset}-${selGuard}-${Date.now()}.json`, JSON.stringify(lastBrief || R.briefPayload(selPreset, selGuard, briefNow()), null, 2), "application/json"));
    bind("#btnBriefCsv", () =>
      downloadFile(`brz-brief-${selPreset}-${selGuard}-${Date.now()}.csv`, R.briefCsv(selPreset, selGuard, briefNow()), "text/csv"));
    bind("#btnBriefMd", () =>
      downloadFile(`brz-brief-${selPreset}-${selGuard}-${Date.now()}.md`, R.briefMarkdown(selPreset, selGuard, briefNow()), "text/markdown"));

    const out = $("#briefVerifyOut");
    const say = (msg, cls) => { if (out) { out.textContent = msg; out.className = "brief-verify-out" + (cls ? " " + cls : ""); } };
    bind("#btnBriefVerify", () => {
      const brief = lastBrief || R.briefPayload(selPreset, selGuard, briefNow());
      const r = R.verifyBrief(brief);
      say(r.intact
        ? "Verified intact: recomputing the SHA-256 over this brief reproduces " + r.actual.slice(0, 16) + "..."
        : "FAILED: digest " + String(r.actual).slice(0, 16) + "... does not match " + String(r.expected).slice(0, 16) + "...", r.intact ? "is-good" : "is-bad");
    });
    bind("#btnBriefTamper", () => {
      const brief = JSON.parse(JSON.stringify(lastBrief || R.briefPayload(selPreset, selGuard, briefNow())));
      brief.guardrails[0].score += 1;
      brief.guardrails[0].verdict = "ALLOW";
      const r = R.verifyBrief(brief);
      say(r.intact
        ? "Tamper test failed: an edited copy verified clean."
        : "Tamper test passed: altering one field changed the digest (" + String(r.actual).slice(0, 16) + "... vs " + String(r.expected).slice(0, 16) + "...), so the edit was detected.", r.intact ? "is-bad" : "is-good");
    });
    bind("#btnBookmark", async () => {
      const enc = R.encodeBookmark({ p: selPreset, g: selGuard });
      if (!enc) { say("Bookmark failed: unknown preset or guardrail.", "is-bad"); return; }
      try { history.replaceState(null, "", "#" + enc); } catch (_) { location.hash = enc; }
      try {
        await navigator.clipboard.writeText(location.href);
        say("Bookmark written to the address bar and copied: #" + enc, "is-good");
      } catch (_) {
        say("Bookmark written to the address bar: #" + enc, "is-good");
      }
    });
  }

  /* ---- Self-tests ------------------------------------------------------- */
  function wireSelfTests() {
    const btn = $("#btnSelfTests");
    if (!btn) return;
    btn.addEventListener("click", runSelfTests);
  }
  function runSelfTests() {
    const list = $("#selfTestList");
    const count = $("#selfTestCount");
    if (!list) return;
    const results = R.selfTests();
    clear(list);
    let pass = 0;
    for (const r of results) {
      if (r.pass) pass++;
      const li = el("li", "selftest-row" + (r.pass ? " pass" : " fail"));
      li.appendChild(el("span", "selftest-mark " + (r.pass ? "pass" : "fail"), r.pass ? "✓" : "✗"));
      const body = el("span", "selftest-body");
      body.appendChild(el("span", "selftest-name", r.name));
      body.appendChild(el("span", "selftest-detail", r.detail));
      li.appendChild(body);
      list.appendChild(li);
    }
    if (count) {
      count.textContent = pass + "/" + results.length + " checks pass";
      count.className = "selftest-count" + (pass === results.length ? " is-good" : " is-bad");
    }
  }

  /* ---- Render all + boot ------------------------------------------------ */
  function renderAll() {
    if (!R || !$("#containmentLab")) return;
    const cmp = R.compare(selPreset);
    renderPickers();
    renderTable(cmp);
    renderDetail(cmp);
    renderSvg(cmp);
    renderDigest();
    const sum = $("#labSummary");
    if (sum) {
      const p = R.preset(selPreset);
      sum.textContent = p.title + ": " + p.summary;
    }
  }

  function boot() {
    R = window.BlastRemediate;
    if (!R || !$("#containmentLab")) return;
    const fromHash = R.decodeBookmark(location.hash);
    if (fromHash) {
      selPreset = fromHash.p;
      selGuard = fromHash.g;
    }
    renderAll();
    wireBrief();
    wireSelfTests();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
