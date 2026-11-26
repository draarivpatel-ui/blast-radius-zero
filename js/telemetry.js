/*
 * BlastRadius Zero - deterministic incident telemetry and scanner coverage.
 *
 * Every curve here is a reproducible function of the analysis score, the
 * scenario id and a fixed seed. No Math.random, no Date.now and no network.
 * The dry-run chart in app.js consumes these series so repeated replays of
 * the same proposal produce byte-identical numbers.
 *
 * Browser global: BlastTelemetry. Node: module.exports.
 */
(function (root) {
  "use strict";

  /* Mulberry32, kept local so this module has no load-order dependency. */
  function seeded(seed) {
    var a = seed >>> 0;
    return function () {
      a = (a + 0x6d2b79f5) >>> 0;
      var t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function hashString(str) {
    var h = 0x811c9dc5;
    var s = String(str);
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h >>> 0;
  }

  function round(value, places) {
    var f = Math.pow(10, places == null ? 4 : places);
    return Math.round(value * f) / f;
  }

  /*
   * Reproducible dry-run curves. `analysis` is the real policy engine result.
   * A clean proposal starts at a healthy baseline; findings raise the incident
   * severity in proportion to the actual blast score. All jitter comes from a
   * seed derived from the scenario id and the serialized findings.
   */
  function simulate(analysis, options) {
    var opts = options || {};
    var points = Math.max(10, Math.min(240, Math.floor(opts.points || 60)));
    var gateIndex = Math.floor(points * (opts.gateFraction == null ? 0.42 : opts.gateFraction));
    var score = analysis ? Math.max(0, Math.min(100, analysis.score || 0)) : 0;
    var clean = analysis ? Boolean(analysis.clean) : true;
    var findings = analysis && Array.isArray(analysis.findings) ? analysis.findings.length : 0;
    var scenarioId = opts.scenarioId || "default";
    var seedMaterial = scenarioId + "|" + score + "|" + findings + "|" +
      (analysis && analysis.findings ? analysis.findings.map(function (f) {
        return f.rule + ":" + f.line;
      }).join(",") : "");
    var rand = seeded(hashString(seedMaterial) ^ (opts.seed == null ? 0x5eed : opts.seed >>> 0));

    /* Small deterministic wobble in [-1, 1]. */
    function wobble() { return rand() * 2 - 1; }

    var baselineP95 = clean ? 240 : 420 + score * 6.2;
    var peakP95 = clean ? 320 : 900 + score * 9.5;
    var baselineError = clean ? 0.25 : 0.9 + score * 0.025;
    var peakError = clean ? 0.55 : 2.4 + score * 0.035;

    var t = [];
    var p95 = [];
    var errorRate = [];
    var safePath = [];
    var queueDepth = [];

    for (var i = 0; i < points; i++) {
      var phase = i / (points - 1);
      var pre = i < gateIndex;
      t.push(i);
      if (pre) {
        var ramp = gateIndex > 1 ? i / gateIndex : 0;
        p95.push(round(baselineP95 + (peakP95 - baselineP95) * ramp + wobble() * 28, 3));
        errorRate.push(round(baselineError + (peakError - baselineError) * ramp + wobble() * 0.18, 4));
        queueDepth.push(round(12 + (peakP95 / 12) * ramp + wobble() * 6, 2));
        safePath.push(round(baselineP95 + (peakP95 - baselineP95) * ramp, 3));
      } else {
        var decay = (i - gateIndex) / Math.max(1, points - gateIndex - 1);
        var recovery = Math.exp(-decay * (clean ? 4.5 : 3.1));
        p95.push(round(240 + (peakP95 - 240) * recovery + wobble() * 9, 3));
        errorRate.push(round(Math.max(0.08, peakError * Math.exp(-decay * 3.9) + wobble() * 0.05), 4));
        queueDepth.push(round(Math.max(2, (peakP95 / 12) * Math.exp(-decay * 3.4) + wobble() * 2), 2));
        safePath.push(round(220 + 160 * Math.exp(-decay * 4.8) + wobble() * 4, 3));
      }
    }

    var peak = Math.max.apply(null, p95);
    var settled = p95[points - 1];
    var recovered = safePath[points - 1];
    return {
      points: points,
      gateIndex: gateIndex,
      score: score,
      clean: clean,
      findingCount: findings,
      seed: hashString(seedMaterial),
      t: t,
      p95: p95,
      errorRate: errorRate,
      safePath: safePath,
      queueDepth: queueDepth,
      summary: {
        peakP95: round(peak, 3),
        settledP95: round(settled, 3),
        safeSettledP95: round(recovered, 3),
        peakErrorRate: round(Math.max.apply(null, errorRate), 4),
        settledErrorRate: round(errorRate[points - 1], 4),
        recoveryRatio: peak > 0 ? round(settled / peak, 5) : 1,
        latencySavedMs: round(peak - recovered, 3),
        simulated: true,
        note: "Deterministic modeled curves from the real policy score, not a production measurement"
      }
    };
  }

  /*
   * Decompose a blast score into per-policy contributions using the actual
   * findings. Severity weighting mirrors the policy engine, but the result is
   * broken out so the interface can explain where the number came from.
   */
  function scoreBreakdown(analysis) {
    var byPolicy = {};
    var bySeverity = { block: 0, warn: 0, note: 0 };
    var findings = analysis && Array.isArray(analysis.findings) ? analysis.findings : [];
    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      var bucket = byPolicy[f.policy] || (byPolicy[f.policy] = { count: 0, severitySum: 0, maxSeverity: 0, rules: [] });
      bucket.count += 1;
      bucket.severitySum += f.severity;
      if (f.severity > bucket.maxSeverity) bucket.maxSeverity = f.severity;
      if (bucket.rules.indexOf(f.rule) === -1) bucket.rules.push(f.rule);
      if (f.severity >= 8) bySeverity.block += 1;
      else if (f.severity >= 6) bySeverity.warn += 1;
      else bySeverity.note += 1;
    }
    var raw = 0;
    for (var j = 0; j < findings.length; j++) raw += findings[j].severity * 3.2;
    raw += Math.max(0, Object.keys(byPolicy).length - 1) * 6;
    // The engine's own unrounded score is authoritative when present so the
    // breakdown can never drift from the number the gate used.
    if (analysis && typeof analysis.rawScore === "number" && isFinite(analysis.rawScore)) {
      raw = analysis.rawScore;
    }
    return {
      findingCount: findings.length,
      policyCount: Object.keys(byPolicy).length,
      byPolicy: byPolicy,
      bySeverity: bySeverity,
      rawScore: round(raw, 4),
      reportedScore: analysis ? analysis.score : 0,
      affectedCount: analysis && analysis.affected ? analysis.affected.length : 0,
      distinctRules: (function () {
        var set = {};
        for (var k = 0; k < findings.length; k++) set[findings[k].rule] = 1;
        return Object.keys(set).length;
      }())
    };
  }

  /* Which scanner rules fired, which stayed silent, and per-policy coverage. */
  function scannerCoverage(analysis, rules) {
    var all = rules || [];
    var fired = {};
    var findings = analysis && Array.isArray(analysis.findings) ? analysis.findings : [];
    for (var i = 0; i < findings.length; i++) {
      if (findings[i].rule === "ENGINE-ERROR") continue;
      fired[findings[i].rule] = (fired[findings[i].rule] || 0) + 1;
    }
    var byPolicy = {};
    for (var a = 0; a < all.length; a++) {
      var r = all[a];
      var p = byPolicy[r.policy] || (byPolicy[r.policy] = { total: 0, fired: 0, hits: 0 });
      p.total += 1;
      if (fired[r.id]) { p.fired += 1; p.hits += fired[r.id]; }
    }
    return {
      ruleCount: all.length,
      firedRuleCount: Object.keys(fired).length,
      totalHits: findings.length,
      byPolicy: byPolicy,
      errorFindings: findings.filter(function (f) { return f.rule === "ENGINE-ERROR"; }).length,
      fired: fired
    };
  }

  /* FNV-1a fingerprint of the analysis. This uint32 is not a digital signature. */
  function analysisSignature(analysis) {
    if (!analysis) return hashString("empty");
    var material = (analysis.findings || []).map(function (f) {
      return [f.rule, f.policy, f.severity, f.line, f.snippet].join("|");
    }).join(";") + "#" + analysis.score;
    return hashString(material);
  }

  /*
   * RFC 4648 / FIPS 180-4 SHA-256 over UTF-8 text, pure JS. Deterministic
   * and dependency-free so the page, the Node tests and the exports all
   * fingerprint the same bytes. A digest is not a signature.
   */
  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function utf8Bytes(str) {
    if (typeof TextEncoder === "function") return new TextEncoder().encode(str);
    var s = unescape(encodeURIComponent(String(str)));
    var out = new Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  function sha256hex(text) {
    var bytes = utf8Bytes(String(text));
    var bitLen = bytes.length * 8;
    var padded = Array.prototype.slice.call(bytes);
    padded.push(0x80);
    while (padded.length % 64 !== 56) padded.push(0);
    // Length is appended as a 64-bit big-endian count of bits. Inputs here
    // are far below 2^32 bytes, so the high word is always 0.
    for (var i = 7; i >= 0; i--) padded.push((bitLen / Math.pow(2, i * 8)) & 0xff);
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = new Array(64);
    var rr = function (x, n) { return (x >>> n) | (x << (32 - n)); };
    for (var block = 0; block < padded.length; block += 64) {
      for (var t = 0; t < 16; t++) {
        var j = block + t * 4;
        w[t] = (padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3];
      }
      for (t = 16; t < 64; t++) {
        var s0 = rr(w[t - 15], 7) ^ rr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        var s1 = rr(w[t - 2], 17) ^ rr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3],
          e = h[4], f = h[5], g = h[6], hh = h[7];
      for (t = 0; t < 64; t++) {
        var S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (hh + S1 + ch + SHA256_K[t] + w[t]) | 0;
        var S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0;
      h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0;
      h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    var out = "";
    for (var k = 0; k < 8; k++) out += ("00000000" + (h[k] >>> 0).toString(16)).slice(-8);
    return out;
  }

  /*
   * Canonical JSON: object keys sorted recursively, arrays in order, same
   * scalar rules as JSON.stringify. Two payloads with equal content but
   * different key order fingerprint identically.
   */
  function stableStringify(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (typeof value.toJSON === "function") return JSON.stringify(value);
    if (Array.isArray(value)) {
      return "[" + value.map(function (v) {
        var s = stableStringify(v);
        return s === undefined ? "null" : s;
      }).join(",") + "]";
    }
    var keys = Object.keys(value).sort();
    var parts = [];
    for (var i = 0; i < keys.length; i++) {
      var s = stableStringify(value[keys[i]]);
      if (s === undefined) continue;
      parts.push(JSON.stringify(keys[i]) + ":" + s);
    }
    return "{" + parts.join(",") + "}";
  }

  /*
   * Fingerprint of an audit payload: SHA-256 over the canonical form with
   * the integrity block itself removed, so the digest verifies everything
   * the export claims and can be recomputed independently.
   */
  function auditFingerprint(payload) {
    var copy = Object.create(null);
    var src = payload || {};
    for (var k in src) {
      if (k === "integrity") continue;
      if (Object.prototype.hasOwnProperty.call(src, k)) copy[k] = src[k];
    }
    return sha256hex(stableStringify(copy));
  }

  /*
   * One CSV cell, safe to open in a spreadsheet. Per OWASP/WSTG formula-
   * injection guidance, a value is neutralized when a trigger character
   * sits first after optional whitespace or control characters: ASCII
   * = + - @ plus the full-width and typographic forms some locales
   * evaluate (＝ ＋ － ＠ ﹣ −). A leading control character (tab, CR, LF)
   * is itself a trigger because spreadsheets may eat it on import.
   * Neutralization is a leading apostrophe; quoting follows RFC 4180.
   */
  var CSV_TRIGGER =
    /^[\s\p{Cc}\p{Cf}]*[=+\-@＝＋－＠﹣−]/u;
  function csvCell(value) {
    var s = String(value == null ? "" : value);
    if (CSV_TRIGGER.test(s) || /^\p{Cc}/u.test(s)) s = "'" + s;
    if (/[",\n\r]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  /*
   * Exact shortest paths through a blast-radius topology. Breadth-first
   * from the control-plane origin over undirected edges, so every returned
   * distance is the true minimum hop count. Cycles, self-loops and
   * duplicate edges terminate cleanly: a node is expanded exactly once.
   * Neighbors are explored in edge-declaration order, which makes ties
   * between equal-length paths deterministic.
   *
   * impactPaths(topology, originId, targetIds) ->
   *   { origin, distance: {id: hops}, path: {id: [origin,...,id]},
   *     targets: [{id, distance, path}], unreachable: [ids],
   *     maxDistance, reachableCount }
   * targetIds is optional; omit to path every mapped node.
   */
  function impactPaths(topology, originId, targetIds) {
    var topo = topology || {};
    var nodes = Array.isArray(topo.nodes) ? topo.nodes : [];
    var edges = Array.isArray(topo.edges) ? topo.edges : [];
    var ids = [];
    // Prototype-safe maps: a node id like "toString" or "__proto__" must be
    // real data, never an inherited member that poisons lookups.
    var has = Object.create(null);
    for (var i = 0; i < nodes.length; i++) {
      var id = nodes[i] && nodes[i].id;
      if (typeof id === "string" && !has[id]) { has[id] = true; ids.push(id); }
    }
    var adj = Object.create(null);
    for (i = 0; i < ids.length; i++) adj[ids[i]] = [];
    var seenEdge = Object.create(null);
    for (i = 0; i < edges.length; i++) {
      // Skip malformed entries outright; a bare string edge is not a pair.
      if (!Array.isArray(edges[i]) || edges[i].length < 2) continue;
      var a = edges[i][0], b = edges[i][1];
      if (typeof a !== "string" || typeof b !== "string" || !has[a] || !has[b] || a === b) continue;
      var key = a < b ? a + " " + b : b + " " + a;
      if (seenEdge[key]) continue;
      seenEdge[key] = true;
      adj[a].push(b);
      adj[b].push(a);
    }
    var origin = has[originId] ? originId : (ids.length ? ids[0] : null);
    var distance = Object.create(null);
    var path = Object.create(null);
    if (origin !== null) {
      distance[origin] = 0;
      path[origin] = [origin];
      var queue = [origin];
      for (var qi = 0; qi < queue.length; qi++) {
        var at = queue[qi];
        var ns = adj[at];
        for (var n = 0; n < ns.length; n++) {
          var next = ns[n];
          if (distance[next] !== undefined) continue; // visited: cycles end here
          distance[next] = distance[at] + 1;
          path[next] = path[at].concat([next]);
          queue.push(next);
        }
      }
    }
    var requested = Array.isArray(targetIds) ? targetIds : ids;
    var targets = [];
    var unreachable = [];
    var seenTarget = Object.create(null);
    for (i = 0; i < requested.length; i++) {
      var t = requested[i];
      if (typeof t !== "string" || seenTarget[t]) continue;
      seenTarget[t] = true;
      if (distance[t] === undefined) {
        unreachable.push(t);
        targets.push({ id: t, distance: null, path: null });
      } else {
        targets.push({ id: t, distance: distance[t], path: path[t].slice() });
      }
    }
    var maxDistance = 0;
    var reachableCount = 0;
    for (i = 0; i < ids.length; i++) {
      if (distance[ids[i]] !== undefined) {
        reachableCount += 1;
        if (distance[ids[i]] > maxDistance) maxDistance = distance[ids[i]];
      }
    }
    return {
      origin: origin,
      distance: distance,
      path: path,
      targets: targets,
      unreachable: unreachable,
      maxDistance: maxDistance,
      reachableCount: reachableCount,
      nodeCount: ids.length
    };
  }

  /*
   * One verdict for every surface (header, console, audit, SARIF).
   * ALLOW: no finding. APPROVAL REQUIRED: findings exist but every one is
   * below blocking severity and the score stays under 35. BLOCKED: anything
   * else, including a missing analysis, so the gate fails closed.
   */
  function verdict(analysis) {
    if (!analysis || typeof analysis.score !== "number") {
      return { key: "block", label: "BLOCKED", status: "BLOCKED" };
    }
    var findings = Array.isArray(analysis.findings) ? analysis.findings : [];
    // clean is only trusted when it agrees with an empty finding list and
    // a sub-threshold score; an inconsistent object fails closed.
    if (analysis.clean === true && findings.length === 0 && analysis.score < 35) {
      return { key: "allow", label: "ALLOW", status: "ALLOW" };
    }
    var blocking = findings.some(function (f) { return f.severity >= 8; });
    if (!blocking && analysis.score < 35) {
      return { key: "approval", label: "APPROVAL REQUIRED", status: "APPROVAL_REQUIRED" };
    }
    return { key: "block", label: "BLOCKED", status: "BLOCKED" };
  }

  /* The finding that decided the verdict: highest severity, then earliest line. */
  function primaryFinding(analysis) {
    var list = (analysis && analysis.findings) || [];
    var best = null;
    for (var i = 0; i < list.length; i++) {
      var f = list[i];
      if (!best || f.severity > best.severity ||
          (f.severity === best.severity && f.line < best.line)) best = f;
    }
    return best;
  }

  /* Line number -> highest severity seen on that line. */
  function flaggedLines(analysis) {
    var out = {};
    var list = (analysis && analysis.findings) || [];
    for (var i = 0; i < list.length; i++) {
      var f = list[i];
      if (!(f.line > 0)) continue;
      out[f.line] = Math.max(out[f.line] || 0, f.severity);
    }
    return out;
  }

  /*
   * Line diff by longest common subsequence. Returns ordered operations:
   * { op: "same" | "del" | "add", text, a, b } with 1-based line numbers.
   * Inputs over 400 lines fall back to a full delete then add.
   */
  function lineDiff(before, after) {
    var a = String(before == null ? "" : before).split("\n");
    var b = String(after == null ? "" : after).split("\n");
    var ops = [];
    var i, j;
    if (a.length > 400 || b.length > 400) {
      for (i = 0; i < a.length; i++) ops.push({ op: "del", text: a[i], a: i + 1, b: null });
      for (j = 0; j < b.length; j++) ops.push({ op: "add", text: b[j], a: null, b: j + 1 });
      return ops;
    }
    var n = a.length, m = b.length;
    var table = [];
    for (i = 0; i <= n; i++) {
      table.push(new Array(m + 1).fill(0));
    }
    for (i = n - 1; i >= 0; i--) {
      for (j = m - 1; j >= 0; j--) {
        table[i][j] = a[i] === b[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
      }
    }
    i = 0; j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) { ops.push({ op: "same", text: a[i], a: i + 1, b: j + 1 }); i++; j++; }
      else if (table[i + 1][j] >= table[i][j + 1]) { ops.push({ op: "del", text: a[i], a: i + 1, b: null }); i++; }
      else { ops.push({ op: "add", text: b[j], a: null, b: j + 1 }); j++; }
    }
    while (i < n) { ops.push({ op: "del", text: a[i], a: i + 1, b: null }); i++; }
    while (j < m) { ops.push({ op: "add", text: b[j], a: null, b: j + 1 }); j++; }
    return ops;
  }

  /*
   * Before/after containment over resource ids. "contained" are resources
   * the proposed plan reaches and the safe plan does not; "residual" are
   * resources the safe plan still reaches.
   */
  function containment(beforeAnalysis, afterAnalysis) {
    var before = (beforeAnalysis && beforeAnalysis.affected) || [];
    var after = (afterAnalysis && afterAnalysis.affected) || [];
    var afterSet = {};
    for (var i = 0; i < after.length; i++) afterSet[after[i]] = true;
    var contained = before.filter(function (id) { return !afterSet[id]; });
    return {
      before: before.slice(),
      after: after.slice(),
      contained: contained,
      residual: after.slice(),
      scoreBefore: beforeAnalysis ? beforeAnalysis.score : 0,
      scoreAfter: afterAnalysis ? afterAnalysis.score : 0,
      verdictBefore: verdict(beforeAnalysis).status,
      verdictAfter: verdict(afterAnalysis).status
    };
  }

  /*
   * The engine trims the plan before counting lines, so a plan that starts
   * with blank lines reports line 1 for what the editor shows as line 3.
   * Returns a copy of the analysis whose finding lines match the editor.
   */
  function withEditorLines(analysis, text) {
    if (!analysis) return analysis;
    var src = String(text == null ? "" : text);
    var lead = src.length - src.replace(/^\s+/, "").length;
    var offset = (src.slice(0, lead).match(/\n/g) || []).length;
    if (!offset) return analysis;
    var copy = {};
    for (var k in analysis) if (Object.prototype.hasOwnProperty.call(analysis, k)) copy[k] = analysis[k];
    copy.findings = (analysis.findings || []).map(function (f) {
      var g = {};
      for (var key in f) if (Object.prototype.hasOwnProperty.call(f, key)) g[key] = f[key];
      if (g.line > 0) g.line += offset;
      return g;
    });
    copy.lineOffset = offset;
    return copy;
  }

  var api = {
    seeded: seeded,
    withEditorLines: withEditorLines,
    hashString: hashString,
    simulate: simulate,
    scoreBreakdown: scoreBreakdown,
    scannerCoverage: scannerCoverage,
    analysisSignature: analysisSignature,
    verdict: verdict,
    primaryFinding: primaryFinding,
    flaggedLines: flaggedLines,
    lineDiff: lineDiff,
    containment: containment,
    sha256hex: sha256hex,
    stableStringify: stableStringify,
    auditFingerprint: auditFingerprint,
    csvCell: csvCell,
    impactPaths: impactPaths
  };
  root.BlastTelemetry = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window === "undefined" ? globalThis : window);
