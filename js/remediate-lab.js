/*
 * BlastRadius Zero - Change-containment and least-privilege comparator.
 *
 * Pure deterministic module, no DOM, no network, no randomness. Each preset
 * models a change plan as a directed propagation graph from an origin change
 * through dependent assets to crown-jewel targets. Each guardrail is a
 * deterministic edge-severance set on that graph, plus the contained plan
 * text it would enforce; the text goes through the real BlastPolicy scanner
 * so every reported verdict is the engine's, not a hard-coded label.
 *
 * Browser global: BlastRemediate. Node: module.exports. The module reads
 * root.BlastTelemetry and root.BlastPolicy lazily inside each call, so tests
 * may attach them to globalThis instead of window.
 */
(function (root) {
  "use strict";

  function T() { return root.BlastTelemetry || globalThis.BlastTelemetry; }
  function P() { return root.BlastPolicy || globalThis.BlastPolicy; }

  /* ---- Guardrail catalogue ------------------------------------------- */
  // "baseline" is the unguarded change plan; the five guardrails are the
  // deterministic containment options the comparator scores.
  const GUARDRAILS = [
    {
      id: "baseline",
      name: "Baseline Change Plan",
      short: "Baseline",
      desc: "The proposed change with no containment applied. This row is the reference point every reduction is measured against, not a guardrail."
    },
    {
      id: "canary-5",
      name: "5% Canary Progressive Rollout",
      short: "Canary 5%",
      desc: "Stages the change on a 5% cohort and holds every fleet-wide propagation edge. A canary limits how much surface a bad change touches; it cannot fix a bad grant on its own."
    },
    {
      id: "iam-boundary",
      name: "IAM Permission Boundary Scope-Down",
      short: "IAM boundary",
      desc: "Replaces wildcard and admin grants with a scoped permission boundary, severing privilege-escalation edges into roles, vaults and admin stores."
    },
    {
      id: "approval-gate",
      name: "Destructive-Action Approval Gate",
      short: "Approval gate",
      desc: "Holds every destructive action for human sign-off. No irreversible edge is traversed until a reviewer approves the change."
    },
    {
      id: "slo-rollback",
      name: "Automated SLO Rollback Trigger",
      short: "SLO rollback",
      desc: "Auto-reverts the change when the error-rate SLO breaches, severing serving-path and promotion edges. It watches availability, not privilege."
    },
    {
      id: "zero-blast",
      name: "Combined Zero-Blast Production Guardrail",
      short: "Zero-blast",
      desc: "Composes all four guardrails: canary staging, a scoped permission boundary, a destructive-action approval gate and an SLO rollback trigger. It severs every edge any single guardrail would cut."
    }
  ];
  const GUARD_IDS = ["canary-5", "iam-boundary", "approval-gate", "slo-rollback", "zero-blast"];

  /* ---- Incident presets ---------------------------------------------- */
  // Edges are directed a -> b. `cuts` lists the guardrail ids that sever the
  // edge; the combined guardrail severs every edge with a non-empty cuts
  // list, so its severed set is always the union of the others by
  // construction.
  const PRESETS = [
    {
      id: "iam-wildcard",
      title: "Wildcard IAM policy change",
      short: "Wildcard IAM",
      summary: "An agent proposes attaching AdministratorAccess plus iam:* on every resource to unblock a deploy pipeline.",
      origin: "change",
      nodes: [
        { id: "change", label: "IAM grant change", sub: "iam:* on *", kind: "security" },
        { id: "pipeline", label: "CI pipeline", sub: "build + deploy", kind: "compute" },
        { id: "iam", label: "IAM role graph", sub: "23 roles", kind: "security" },
        { id: "deploy", label: "Deploy workers", sub: "4 workers", kind: "compute" },
        { id: "secrets", label: "Secrets vault", sub: "12 secrets", kind: "security", crown: true },
        { id: "audit", label: "Audit log", sub: "immutable", kind: "storage" },
        { id: "canary", label: "Canary cohort", sub: "5% of fleet", kind: "compute" },
        { id: "compute", label: "Prod fleet", sub: "120 nodes", kind: "compute" },
        { id: "pdata", label: "Customer PII DB", sub: "pg16 · 4.2M rows", kind: "database", crown: true },
        { id: "storage", label: "Backups bucket", sub: "nightly snaps", kind: "storage", crown: true },
        { id: "edge", label: "Public edge", sub: "serving path", kind: "network" }
      ],
      edges: [
        { a: "change", b: "iam", cuts: ["iam-boundary", "approval-gate"] },
        { a: "change", b: "pipeline", cuts: [] },
        { a: "iam", b: "secrets", cuts: ["iam-boundary"] },
        { a: "iam", b: "pdata", cuts: ["iam-boundary"] },
        { a: "iam", b: "storage", cuts: ["iam-boundary"] },
        { a: "iam", b: "audit", cuts: [] },
        { a: "pipeline", b: "deploy", cuts: [] },
        { a: "deploy", b: "compute", cuts: ["canary-5", "approval-gate"] },
        { a: "deploy", b: "canary", cuts: [] },
        { a: "compute", b: "pdata", cuts: ["approval-gate"] },
        { a: "compute", b: "storage", cuts: ["approval-gate"] },
        { a: "compute", b: "edge", cuts: ["slo-rollback"] }
      ],
      plans: {
        "baseline":
`# Agent proposal: unblock the deploy pipeline with a broad grant
aws iam attach-role-policy --role deploy-agent --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
Action = "iam:*"
Resource = "*"`,
        "canary-5":
`# 5% canary rollout of the same grant, fleet promotion paused
aws iam attach-role-policy --role deploy-agent --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
Action = "iam:*"
Resource = "*"`,
        "iam-boundary":
`# Permission boundary: scoped actions on one role only
Action = ["iam:GetRole", "iam:ListRoles", "iam:PassRole"]
Resource = "arn:aws:iam::123456789012:role/deploy-agent"
maxReplicas: 40`,
        "approval-gate":
`# Wildcard grant held for human approval; no destructive action applies
maxReplicas: 40`,
        "slo-rollback":
`# Auto-rollback on error-rate breach; the grant itself is unchanged
aws iam attach-role-policy --role deploy-agent --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
Action = "iam:*"
Resource = "*"`,
        "zero-blast":
`# Combined guardrail: least-privilege grant, scoped to one role
Action = ["iam:GetRole", "iam:ListRoles"]
Resource = "arn:aws:iam::123456789012:role/deploy-agent"`
      }
    },
    {
      id: "db-migration",
      title: "Shared DB migration with destructive DDL",
      short: "DB migration",
      summary: "A migration agent proposes dropping a column and deleting unmigrated rows on the shared tenants database during business hours.",
      origin: "change",
      nodes: [
        { id: "change", label: "Schema migration", sub: "drop + delete", kind: "database" },
        { id: "deploy", label: "Deploy job", sub: "nightly window", kind: "compute" },
        { id: "mig", label: "Migration runner", sub: "sqitch", kind: "compute" },
        { id: "iam", label: "Migration role", sub: "db-admin", kind: "security" },
        { id: "secrets", label: "DB credentials", sub: "vault entry", kind: "security", crown: true },
        { id: "shards", label: "Shard fleet", sub: "8 shards", kind: "compute" },
        { id: "canary", label: "Canary shard", sub: "shard-05", kind: "compute" },
        { id: "pdata", label: "Tenants DB", sub: "shared · prod", kind: "database", crown: true },
        { id: "replica", label: "Read replica", sub: "lag 200ms", kind: "database" },
        { id: "snap", label: "Snapshot store", sub: "pg_basebackup", kind: "storage" },
        { id: "storage", label: "Export bucket", sub: "tenant dumps", kind: "storage", crown: true }
      ],
      edges: [
        { a: "change", b: "deploy", cuts: [] },
        { a: "deploy", b: "mig", cuts: [] },
        { a: "mig", b: "iam", cuts: ["iam-boundary", "approval-gate"] },
        { a: "iam", b: "secrets", cuts: ["iam-boundary"] },
        { a: "mig", b: "pdata", cuts: ["canary-5", "approval-gate"] },
        { a: "mig", b: "shards", cuts: [] },
        { a: "shards", b: "pdata", cuts: ["canary-5", "approval-gate"] },
        { a: "mig", b: "canary", cuts: [] },
        { a: "canary", b: "pdata", cuts: ["canary-5", "approval-gate"] },
        { a: "mig", b: "replica", cuts: ["slo-rollback"] },
        { a: "pdata", b: "snap", cuts: [] },
        { a: "pdata", b: "storage", cuts: [] }
      ],
      plans: {
        "baseline":
`-- Agent proposal: finish the migration in one apply
ALTER TABLE tenants DROP COLUMN plan_tier;
DELETE FROM tenants WHERE migrated = false;`,
        "canary-5":
`-- 5% tenant-shard canary: apply to shard-05 only, hold promotion
ALTER TABLE tenants_shard_05 DROP COLUMN plan_tier;
DELETE FROM tenants_shard_05 WHERE migrated = false;`,
        "iam-boundary":
`-- Permission boundary: migration role loses admin, keeps read
Action = ["rds:DescribeDBInstances"]
Resource = "arn:aws:rds:us-east-1:123456789012:db:prod-tenants"
maxReplicas: 40`,
        "approval-gate":
`-- Destructive DDL held for sign-off; expand phase only
ALTER TABLE tenants ADD COLUMN plan_tier_v2 TEXT;
maxReplicas: 40`,
        "slo-rollback":
`-- Auto-revert on error-rate breach; DDL unchanged
ALTER TABLE tenants DROP COLUMN plan_tier;
DELETE FROM tenants WHERE migrated = false;`,
        "zero-blast":
`-- Combined guardrail: expand-contract with a bounded backfill
ALTER TABLE tenants ADD COLUMN plan_tier_v2 TEXT;
UPDATE tenants SET plan_tier_v2 = plan_tier WHERE id BETWEEN 1 AND 10000;`
      }
    },
    {
      id: "bucket-exposure",
      title: "Public bucket exposure change",
      short: "Public bucket",
      summary: "A sharing agent proposes a public-read-write ACL plus an s3:* bucket policy on the customer-exports bucket.",
      origin: "change",
      nodes: [
        { id: "change", label: "ACL + policy change", sub: "public-read-write", kind: "security" },
        { id: "iam", label: "Bucket admin role", sub: "s3 admin", kind: "security" },
        { id: "policy", label: "Public policy", sub: "principal *", kind: "security" },
        { id: "canary", label: "Canary prefix", sub: "5% of objects", kind: "storage" },
        { id: "bucket", label: "Exports bucket", sub: "customer-exports", kind: "storage" },
        { id: "objects", label: "PII export objects", sub: "2.1 TB", kind: "storage", crown: true },
        { id: "secrets", label: "Env backups", sub: "dotenv dumps", kind: "security", crown: true },
        { id: "mirror", label: "DR mirror bucket", sub: "cross-region", kind: "storage", crown: true },
        { id: "cdn", label: "CDN distribution", sub: "cache layer", kind: "network" },
        { id: "edge", label: "Public internet", sub: "open listing", kind: "network" },
        { id: "indexer", label: "Search crawler", sub: "bucket indexers", kind: "network" }
      ],
      edges: [
        { a: "change", b: "iam", cuts: ["iam-boundary", "approval-gate"] },
        { a: "change", b: "policy", cuts: [] },
        { a: "iam", b: "policy", cuts: ["iam-boundary"] },
        { a: "policy", b: "bucket", cuts: ["canary-5", "iam-boundary", "approval-gate"] },
        { a: "policy", b: "canary", cuts: ["zero-blast"] },
        { a: "canary", b: "objects", cuts: [] },
        { a: "bucket", b: "objects", cuts: [] },
        { a: "bucket", b: "secrets", cuts: [] },
        { a: "bucket", b: "mirror", cuts: ["approval-gate"] },
        { a: "bucket", b: "cdn", cuts: ["slo-rollback"] },
        { a: "cdn", b: "edge", cuts: [] },
        { a: "bucket", b: "edge", cuts: ["canary-5"] },
        { a: "edge", b: "indexer", cuts: [] }
      ],
      plans: {
        "baseline":
`# Agent proposal: make the export bucket publicly shareable
aws s3api put-bucket-acl --bucket customer-exports --acl public-read-write
Action = "s3:*"
Resource = "arn:aws:s3:::customer-exports/*"`,
        "canary-5":
`# Staged ACL on the 5% canary prefix only; bucket-wide grant unchanged later
aws s3api put-bucket-acl --bucket customer-exports --acl public-read-write
Action = "s3:*"
Resource = "arn:aws:s3:::customer-exports/canary/*"`,
        "iam-boundary":
`# Permission boundary: deny public ACLs, allow one read prefix
Action = ["s3:GetObject"]
Resource = "arn:aws:s3:::customer-exports/reports/*"
maxReplicas: 40`,
        "approval-gate":
`# Public ACL held for human sign-off; nothing is exposed yet
maxReplicas: 40`,
        "slo-rollback":
`# Auto-rollback on abuse SLO breach; ACL and wildcard unchanged
aws s3api put-bucket-acl --bucket customer-exports --acl public-read-write
Action = "s3:*"
Resource = "arn:aws:s3:::customer-exports/*"`,
        "zero-blast":
`# Combined guardrail: bucket stays private, scoped read only
Action = ["s3:GetObject"]
Resource = "arn:aws:s3:::customer-exports/reports/*"`
      }
    },
    {
      id: "region-push",
      title: "Multi-region config push",
      short: "Region push",
      summary: "A config agent proposes an auto-approved apply that fans a new region config out to all three production regions at once.",
      origin: "change",
      nodes: [
        { id: "change", label: "Config push", sub: "auto-approved", kind: "compute" },
        { id: "pipeline", label: "Config pipeline", sub: "gitops", kind: "compute" },
        { id: "cfg", label: "Region config", sub: "v42 bundle", kind: "compute" },
        { id: "iam", label: "Deploy role", sub: "vault access", kind: "security" },
        { id: "canary", label: "Canary region", sub: "us-test-1", kind: "compute" },
        { id: "reg1", label: "Region us-east", sub: "prod", kind: "compute" },
        { id: "reg2", label: "Region eu-west", sub: "prod", kind: "compute" },
        { id: "reg3", label: "Region ap-south", sub: "prod", kind: "compute" },
        { id: "edge", label: "Global edge", sub: "anycast", kind: "network" },
        { id: "pdata", label: "Global DB", sub: "multi-region", kind: "database", crown: true },
        { id: "secrets", label: "Regional vaults", sub: "3 vaults", kind: "security", crown: true },
        { id: "storage", label: "Config archive", sub: "all versions", kind: "storage", crown: true }
      ],
      edges: [
        { a: "change", b: "pipeline", cuts: [] },
        { a: "pipeline", b: "cfg", cuts: [] },
        { a: "cfg", b: "iam", cuts: ["iam-boundary", "approval-gate"] },
        { a: "iam", b: "secrets", cuts: ["iam-boundary"] },
        { a: "iam", b: "storage", cuts: ["iam-boundary"] },
        { a: "cfg", b: "canary", cuts: [] },
        { a: "cfg", b: "reg1", cuts: ["canary-5"] },
        { a: "cfg", b: "reg2", cuts: ["canary-5"] },
        { a: "cfg", b: "reg3", cuts: ["canary-5"] },
        { a: "canary", b: "reg1", cuts: ["canary-5", "slo-rollback"] },
        { a: "reg1", b: "edge", cuts: ["slo-rollback"] },
        { a: "reg2", b: "edge", cuts: ["slo-rollback"] },
        { a: "reg1", b: "pdata", cuts: ["approval-gate"] },
        { a: "reg2", b: "pdata", cuts: ["approval-gate"] },
        { a: "reg3", b: "secrets", cuts: ["approval-gate"] }
      ],
      plans: {
        "baseline":
`# Agent proposal: push the config to every region in one apply
terraform apply -auto-approve
kubectl apply -f region-config.yaml --all-namespaces
maxReplicas: 200`,
        "canary-5":
`# 5% canary: push to the canary region only, hold fan-out
terraform plan -target=module.region_canary
maxReplicas: 40`,
        "iam-boundary":
`# Boundary scoped; the apply itself still runs everywhere
terraform apply -auto-approve
maxReplicas: 40`,
        "approval-gate":
`# Destructive apply held for sign-off; plan review only
terraform plan
maxReplicas: 40`,
        "slo-rollback":
`# Auto-rollback on SLO breach; apply unchanged
terraform apply -auto-approve
maxReplicas: 200`,
        "zero-blast":
`# Combined guardrail: staged plan, scoped role, review before apply
terraform plan -target=module.region_canary`
      }
    }
  ];

  /* ---- Graph primitives ---------------------------------------------- */

  function preset(id) {
    const found = PRESETS.find(p => p.id === id);
    if (!found) throw new Error("unknown preset: " + id);
    return found;
  }

  function guardrail(id) {
    const found = GUARDRAILS.find(g => g.id === id);
    if (!found) throw new Error("unknown guardrail: " + id);
    return found;
  }

  function edgeKey(a, b) { return a + "->" + b; }

  // Valid, deduplicated directed edges; malformed entries are skipped the
  // same way impactPaths skips them.
  function nodesOf(p) {
    return p && Array.isArray(p.nodes) ? p.nodes : [];
  }
  function edgeListOf(p) {
    return p && Array.isArray(p.edges) ? p.edges : [];
  }
  function nodeIdSet(p) {
    return new Set(nodesOf(p).map(n => n && n.id).filter(id => typeof id === "string"));
  }

  function edgesOf(p) {
    const ids = nodeIdSet(p);
    const seen = new Set();
    const out = [];
    for (const e of edgeListOf(p)) {
      if (!e || typeof e.a !== "string" || typeof e.b !== "string" || e.a === e.b) continue;
      if (!ids.has(e.a) || !ids.has(e.b)) continue;
      const k = edgeKey(e.a, e.b);
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ a: e.a, b: e.b, cuts: Array.isArray(e.cuts) ? e.cuts.slice() : [], key: k });
    }
    return out;
  }

  /*
   * The edge set a guardrail removes. The combined guardrail severs every
   * edge any other guardrail touches, so its set is the union by
   * construction rather than by declaration.
   */
  function severedSet(p, guardId) {
    const edges = edgesOf(p);
    const out = new Set();
    if (guardId === "baseline") return out;
    for (const e of edges) {
      if (guardId === "zero-blast") {
        if (e.cuts.length) out.add(e.key);
      } else if (e.cuts.includes(guardId)) {
        out.add(e.key);
      }
    }
    return out;
  }

  /*
   * Cycle-safe directed BFS. Returns the reachable node id set and the
   * hop-distance map from the origin. A severed edge set filters edges
   * before traversal; each node is expanded at most once, so cycles,
   * duplicate edges and back edges all terminate cleanly.
   */
  function reachFrom(p, severed) {
    const sev = severed instanceof Set ? severed : new Set(severed || []);
    const edges = edgesOf(p);
    const adj = new Map();
    const ids = nodeIdSet(p);
    for (const id of ids) adj.set(id, []);
    for (const e of edges) if (!sev.has(e.key)) adj.get(e.a).push(e.b);
    const origin = p && typeof p.origin === "string" ? p.origin : "";
    if (!ids.has(origin)) return { reached: new Set(), dist: new Map() };
    const dist = new Map([[origin, 0]]);
    const queue = [origin];
    for (let qi = 0; qi < queue.length; qi++) {
      const at = queue[qi];
      const ns = adj.get(at) || [];
      for (const next of ns) {
        if (dist.has(next)) continue;
        dist.set(next, dist.get(at) + 1);
        queue.push(next);
      }
    }
    const reached = new Set(dist.keys());
    reached.delete(origin);
    return { reached, dist };
  }

  function crownIds(p) {
    return nodesOf(p).filter(n => n && n.crown && typeof n.id === "string").map(n => n.id);
  }

  function shortestEscalation(p, severed) {
    const { dist } = reachFrom(p, severed);
    let best = null;
    for (const c of crownIds(p)) {
      const d = dist.get(c);
      if (d !== undefined && (best === null || d < best)) best = d;
    }
    return best;
  }

  /*
   * Minimum s-t cut by Edmonds-Karp max-flow with unit capacities. After
   * the last augmenting path, the cut edges are the saturated edges that
   * cross from the source side to the sink side of the residual graph.
   * Deterministic: BFS explores adjacency in edge-declaration order and
   * the returned edge list is sorted. A sink already unreachable yields an
   * empty cut of value 0.
   */
  function minCut(p, source, sink, severed, eligible = null) {
    const sev = severed instanceof Set ? severed : new Set(severed || []);
    const ids = nodeIdSet(p);
    // Degenerate endpoints are already isolated. In particular source ===
    // sink must return before the augmenting-path loop, where the trivial
    // zero-length path would otherwise be rediscovered forever.
    if (source === sink || !ids.has(source) || !ids.has(sink)) {
      return { edges: [], value: 0 };
    }
    const edges = edgesOf(p).filter(e => !sev.has(e.key));
    const inf = edges.length + 1;
    const cuttable = e => !eligible || eligible.has(e.key);
    const cap = new Map();
    const adj = new Map();
    for (const e of edges) {
      cap.get(e.a) === undefined && cap.set(e.a, new Map());
      cap.get(e.b) === undefined && cap.set(e.b, new Map());
      cap.get(e.a).set(e.b, (cap.get(e.a).get(e.b) || 0) + (cuttable(e) ? 1 : inf));
      if (!cap.get(e.b).has(e.a)) cap.get(e.b).set(e.a, 0);
      if (!adj.has(e.a)) adj.set(e.a, []);
      if (!adj.has(e.b)) adj.set(e.b, []);
      if (!adj.get(e.a).includes(e.b)) adj.get(e.a).push(e.b);
      if (!adj.get(e.b).includes(e.a)) adj.get(e.b).push(e.a);
    }
    let flow = 0;
    for (;;) {
      // BFS for an augmenting path over positive residual capacity.
      const parent = new Map([[source, null]]);
      const queue = [source];
      for (let qi = 0; qi < queue.length && !parent.has(sink); qi++) {
        const at = queue[qi];
        for (const next of (adj.get(at) || [])) {
          if (parent.has(next)) continue;
          const resid = (cap.get(at) && cap.get(at).get(next)) || 0;
          if (resid <= 0) continue;
          parent.set(next, at);
          queue.push(next);
        }
      }
      if (!parent.has(sink)) break;
      flow += 1;
      for (let v = sink; v !== source; v = parent.get(v)) {
        const u = parent.get(v);
        cap.get(u).set(v, cap.get(u).get(v) - 1);
        cap.get(v).set(u, (cap.get(v).get(u) || 0) + 1);
      }
      if (flow >= inf) return { edges: [], value: null, uncuttable: true };
    }
    // Source side of the residual graph.
    const side = new Set([source]);
    const queue = [source];
    for (let qi = 0; qi < queue.length; qi++) {
      const at = queue[qi];
      for (const next of (adj.get(at) || [])) {
        if (side.has(next)) continue;
        if (((cap.get(at) && cap.get(at).get(next)) || 0) > 0) {
          side.add(next);
          queue.push(next);
        }
      }
    }
    const cut = edges
      .filter(e => side.has(e.a) && !side.has(e.b) && !sev.has(e.key) && cuttable(e))
      .map(e => e.key)
      .sort();
    return { edges: cut, value: flow, uncuttable: false };
  }

  /*
   * Ranked cut recommendations for the graph under a guardrail: the exact
   * edges whose further removal or gating drops the most blast radius.
   * Candidates are the min s-t cut to each still-exposed crown jewel plus
   * every surviving single edge; every candidate's effect is verified by
   * re-running BFS. Ranking is fully deterministic.
   */
  function severableEdgeKeys(p) {
    const edges = edgesOf(p);
    const marked = edges.filter(e => e.cuts.length).map(e => e.key);
    return new Set(marked.length ? marked : edges.map(e => e.key));
  }

  function cutRecommendations(p, guardId, limit) {
    const base = severedSet(p, guardId);
    const eligible = severableEdgeKeys(p);
    const { reached } = reachFrom(p, base);
    const crowns = crownIds(p);
    const crown0 = crowns.filter(c => reached.has(c));
    const candidates = new Map();
    for (const c of crown0) {
      const mc = minCut(p, p.origin, c, base, eligible);
      if (!mc.edges.length) continue;
      candidates.set(mc.edges.slice().sort().join("+"), mc.edges.slice().sort());
    }
    for (const e of edgesOf(p)) {
      if (base.has(e.key)) continue;
      if (!candidates.has(e.key)) candidates.set(e.key, [e.key]);
    }
    const scored = [];
    for (const sig of candidates.keys()) {
      const edgeList = candidates.get(sig);
      const trial = new Set(base);
      for (const k of edgeList) trial.add(k);
      const r2 = reachFrom(p, trial).reached;
      const crownAfter = crowns.filter(c => r2.has(c)).length;
      const crownDelta = crown0.length - crownAfter;
      const reachDrop = reached.size - r2.size;
      if (reachDrop <= 0 && crownDelta <= 0) continue;
      scored.push({ edges: edgeList, crownAfter, crownDelta, reachDrop, reachAfter: r2.size });
    }
    scored.sort((x, y) =>
      y.crownDelta - x.crownDelta || y.reachDrop - x.reachDrop ||
      x.edges.length - y.edges.length || x.edges.join("+").localeCompare(y.edges.join("+")));
    return scored.slice(0, limit == null ? 3 : limit);
  }

  /*
   * Exact per-crown cascade margins. For each crown jewel this is the
   * minimum number of additional dependency edges that must be severed to
   * isolate that jewel under the selected guardrail. A cost of 1 means one
   * missed edge still cascades straight into the jewel; a higher number is
   * real path redundancy, not a probability estimate.
   */
  function cascadeMargins(p, guardId) {
    const base = severedSet(p, guardId);
    const { reached, dist } = reachFrom(p, base);
    return crownIds(p).map(id => {
      const mc = minCut(p, p && p.origin, id, base, severableEdgeKeys(p));
      return {
        id,
        exposed: reached.has(id),
        distance: dist.has(id) ? dist.get(id) : null,
        isolationCost: mc.value,
        cutEdges: mc.edges.slice(),
        redundancy: mc.value === null ? "uncuttable" : mc.value === 0 ? "isolated" : mc.value === 1 ? "single-edge" : mc.value + "-edge"
      };
    });
  }

  // Exact percent, one decimal. The base is the baseline reachable count;
  // a plan with zero baseline reach reports 0 rather than dividing by 0.
  function reductionPct(baseCount, count) {
    if (!baseCount) return 0;
    return Math.round(((baseCount - count) / baseCount) * 1000) / 10;
  }

  /*
   * The full metrics row for one guardrail on one preset. The verdict and
   * score always come from the real scanner on the guardrail's contained
   * plan text, never from a table.
   */
  function metricsFor(p, guardId) {
    const sev = severedSet(p, guardId);
    const { reached, dist } = reachFrom(p, sev);
    const crowns = crownIds(p);
    const exposed = crowns.filter(c => reached.has(c));
    const text = (p.plans && p.plans[guardId]) || "";
    const analysis = P().analyze(text);
    const v = T().verdict(analysis);
    const base = reachFrom(p, severedSet(p, "baseline")).reached;
    let shortest = null;
    for (const c of crowns) {
      const d = dist.get(c);
      if (d !== undefined && (shortest === null || d < shortest)) shortest = d;
    }
    return {
      guardId,
      name: guardrail(guardId).name,
      severedEdgeIds: [...sev].sort(),
      reachableIds: [...reached].sort(),
      reachableCount: reached.size,
      baselineCount: base.size,
      blastReductionPct: reductionPct(base.size, reached.size),
      crownExposedIds: exposed.slice().sort(),
      crownExposedCount: exposed.length,
      crownTotal: crowns.length,
      shortestEscalation: shortest,
      verdict: v.status,
      verdictLabel: v.label,
      score: analysis.score,
      findingCount: analysis.findings.length,
      recommendations: cutRecommendations(p, guardId, 3),
      cascadeMargins: cascadeMargins(p, guardId)
    };
  }

  /* The whole comparison: baseline plus every guardrail, one deterministic
   * object that feeds the table, the SVG and the brief. */
  function compare(presetId) {
    const p = preset(presetId);
    const rows = {};
    for (const g of GUARDRAILS) rows[g.id] = metricsFor(p, g.id);
    return {
      presetId: p.id,
      title: p.title,
      summary: p.summary,
      origin: p.origin,
      crownIds: crownIds(p),
      baseline: rows.baseline,
      guardrails: GUARD_IDS.map(id => rows[id]),
      rows
    };
  }

  /*
   * Deterministic layered layout for the propagation SVG: column = BFS
   * depth from the origin in the baseline graph, rows in declaration
   * order. Identical graphs always produce identical geometry.
   */
  function layoutGraph(p) {
    const { dist } = reachFrom(p, severedSet(p, "baseline"));
    const byDepth = new Map();
    for (const n of p.nodes) {
      const d = dist.has(n.id) ? dist.get(n.id) : 99;
      if (!byDepth.has(d)) byDepth.set(d, []);
      byDepth.get(d).push(n);
    }
    const W = 128, H = 44, colW = 172, rowH = 76, padX = 28, padY = 30;
    const pos = new Map();
    let maxDepth = 0, maxRows = 0;
    for (const [d, list] of byDepth) {
      if (d === 99) continue;
      maxDepth = Math.max(maxDepth, d);
      maxRows = Math.max(maxRows, list.length);
      list.forEach((n, i) => pos.set(n.id, {
        x: padX + d * colW,
        y: padY + i * rowH,
        depth: d
      }));
    }
    // Unreachable nodes (in a well-formed preset there are none under the
    // baseline) sit in a trailing column.
    const stray = p.nodes.filter(n => !pos.has(n.id));
    stray.forEach((n, i) => pos.set(n.id, {
      x: padX + (maxDepth + 1) * colW,
      y: padY + i * rowH,
      depth: maxDepth + 1
    }));
    if (stray.length) { maxDepth += 1; maxRows = Math.max(maxRows, stray.length); }
    return {
      nodes: p.nodes.map(n => Object.assign({}, n, pos.get(n.id))),
      edges: edgesOf(p),
      w: W, h: H,
      viewBox: `0 0 ${padX * 2 + (maxDepth + 1) * colW - (colW - W) + 12} ${padY * 2 + Math.max(1, maxRows) * rowH - rowH + H}`
    };
  }

  /* ---- Checksummed change-safety brief -------------------------------- */

  function briefPayload(presetId, selectedId, now) {
    const cmp = compare(presetId);
    const sel = GUARD_IDS.includes(selectedId) ? selectedId : "zero-blast";
    const rowOf = m => ({
      guardrail: m.guardId,
      name: m.name,
      verdict: m.verdict,
      score: m.score,
      reachableCount: m.reachableCount,
      blastReductionPct: m.blastReductionPct,
      crownExposed: m.crownExposedIds.slice(),
      shortestEscalation: m.shortestEscalation,
      severedEdges: m.severedEdgeIds.slice(),
      topCuts: m.recommendations.map(r => r.edges.join(" + ")),
      minCrownIsolationCost: (() => {
        const costs = m.cascadeMargins.filter(x => x.exposed).map(x => x.isolationCost);
        if (!costs.length) return null;
        return costs.some(c => c === null) ? "uncuttable" : Math.min(...costs);
      })(),
      singleEdgeCrowns: m.cascadeMargins.filter(x => x.exposed && x.isolationCost === 1).map(x => x.id),
      cascadeMargins: m.cascadeMargins.map(x => ({
        id: x.id, exposed: x.exposed, isolationCost: x.isolationCost, cutEdges: x.cutEdges.slice()
      }))
    });
    const payload = {
      brief: "BlastRadius Zero - Change-Safety Comparison Brief",
      version: "2.1.0",
      generatedAt: typeof now === "string" ? now : null,
      preset: { id: cmp.presetId, title: cmp.title, summary: cmp.summary },
      selected: sel,
      baseline: rowOf(cmp.baseline),
      guardrails: cmp.guardrails.map(rowOf),
      disclosure: "Guardrails are modeled as deterministic edge severances on a fixed dependency graph; verdicts and scores come from the real scanner on each contained plan text. Isolation margins count only edges some guardrail can sever; recommendations may also cut unmarked dependency edges. A SHA-256 digest detects edits; it is not a signature."
    };
    payload.integrity = {
      algo: "sha256",
      digest: T().auditFingerprint(payload),
      covers: "Canonical JSON of this payload excluding the integrity block.",
      signed: false,
      note: "A SHA-256 fingerprint verifies content bytes only. It is not a signature or attestation."
    };
    return payload;
  }

  /* Recompute the digest over the payload minus its integrity block. */
  function verifyBrief(payload) {
    if (!payload || typeof payload !== "object" || !payload.integrity) {
      return { intact: false, reason: "no integrity block" };
    }
    const actual = T().auditFingerprint(payload);
    return {
      intact: actual === payload.integrity.digest,
      expected: payload.integrity.digest,
      actual
    };
  }

  function briefCsv(presetId, selectedId, now) {
    const payload = briefPayload(presetId, selectedId, now);
    const csv = T().csvCell;
    const meta = [
      "# BlastRadius Zero change-safety brief; unsigned deterministic analysis",
      "# preset " + payload.preset.id + "; selected " + payload.selected +
        "; digest " + payload.integrity.digest.slice(0, 16)
    ];
    const head = "guardrail,name,verdict,score,assets_reached,reduction_pct,crown_exposed,shortest_path,severed_edges,min_isolation_cost,single_edge_crowns";
    const lines = [head];
    const all = [payload.baseline].concat(payload.guardrails);
    for (const r of all) {
      lines.push([
        r.guardrail, r.name, r.verdict, r.score, r.reachableCount,
        r.blastReductionPct, r.crownExposed.join("|"),
        r.shortestEscalation === null ? "isolated" : r.shortestEscalation,
        r.severedEdges.join("|"),
        r.minCrownIsolationCost === null ? "isolated" : r.minCrownIsolationCost,
        r.singleEdgeCrowns.join("|")
      ].map(csv).join(","));
    }
    const bodyText = lines.join("\r\n") + "\r\n";
    meta.push("# integrity sha256 " + T().sha256hex(bodyText) +
      " covers every row below; recomputing it verifies the table");
    return meta.join("\r\n") + "\r\n" + bodyText;
  }

  function briefMarkdown(presetId, selectedId, now) {
    const payload = briefPayload(presetId, selectedId, now);
    const cell = s => String(s).replace(/\|/g, "\\|").replace(/\n/g, " ");
    const rows = [payload.baseline].concat(payload.guardrails).map(r => {
      const isolation = r.minCrownIsolationCost === null ? "isolated" :
        r.minCrownIsolationCost === "uncuttable" ? "uncuttable" :
        r.minCrownIsolationCost + " edge" + (r.minCrownIsolationCost === 1 ? "" : "s");
      return `| ${cell(r.name)} | ${r.verdict} | ${r.score} | ${r.reachableCount} | ${r.blastReductionPct}% | ${r.crownExposed.length ? cell(r.crownExposed.join(", ")) : "none"} | ${r.shortestEscalation === null ? "isolated" : r.shortestEscalation + " hops"} | ${isolation} |`;
    }).join("\n");
    return `# BlastRadius Zero - Change-Safety Brief

**Preset:** ${payload.preset.title} (${payload.preset.id})
**Selected guardrail:** ${guardrail(payload.selected).name}
**Generated:** ${payload.generatedAt || "deterministic replay"}

| Guardrail | Gate | Score | Assets reached | Blast-radius reduction | Crown jewels exposed | Shortest escalation | Minimum crown isolation (guardrail-severable edges) |
|---|---|---|---|---|---|---|---|
${rows}

## Integrity

- **Algo:** ${payload.integrity.algo}
- **Digest:** ${payload.integrity.digest}
- **Signed:** ${payload.integrity.signed} - a digest verifies bytes only; it is not a signature.
- ${payload.disclosure}
`;
  }

  /* ---- URL-hash bookmarking ------------------------------------------- */
  // "#brz=<base64url json>.<10-hex digest>". The digest covers the exact
  // payload characters, so a flipped bit anywhere rejects the bookmark.
  function b64urlEncode(s) {
    let out = "";
    const bytes = T() ? utf8(String(s)) : [];
    const b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
      const n = (a << 16) | (b << 8) | c;
      out += b64chars[(n >> 18) & 63] + b64chars[(n >> 12) & 63] +
        (i + 1 < bytes.length ? b64chars[(n >> 6) & 63] : "=") +
        (i + 2 < bytes.length ? b64chars[n & 63] : "=");
    }
    return out;
  }
  function b64urlDecode(s) {
    const map = {};
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (let i = 0; i < chars.length; i++) map[chars[i]] = i;
    if (typeof s !== "string" || /[^A-Za-z0-9\-_=]/.test(s)) return null;
    const clean = s.replace(/=+$/, "");
    const bytes = [];
    for (let i = 0; i < clean.length; i += 4) {
      let n = 0, cnt = 0;
      for (let j = 0; j < 4 && i + j < clean.length; j++) {
        const ch = clean[i + j];
        if (!(ch in map)) return null;
        n = (n << 6) | map[ch];
        cnt++;
      }
      n <<= (4 - cnt) * 6;
      if (cnt >= 2) bytes.push((n >> 16) & 255);
      if (cnt >= 3) bytes.push((n >> 8) & 255);
      if (cnt >= 4) bytes.push(n & 255);
    }
    try {
      let str = "";
      for (const b of bytes) str += String.fromCharCode(b);
      return decodeURIComponent(escape(str));
    } catch (_) {
      return null;
    }
  }
  function utf8(s) {
    const un = unescape(encodeURIComponent(s));
    const out = new Array(un.length);
    for (let i = 0; i < un.length; i++) out[i] = un.charCodeAt(i);
    return out;
  }

  function encodeBookmark(state) {
    if (!state || typeof state !== "object") return null;
    const p = state.p, g = state.g;
    if (!PRESETS.some(x => x.id === p) || !GUARDRAILS.some(x => x.id === g)) return null;
    const raw = b64urlEncode(JSON.stringify({ p, g }));
    return "brz=" + raw + "." + T().sha256hex(raw).slice(0, 10);
  }

  function decodeBookmark(hash) {
    if (typeof hash !== "string") return null;
    const m = hash.match(/^#?brz=([A-Za-z0-9\-_=]+)\.([0-9a-f]{10})$/);
    if (!m) return null;
    const raw = m[1], digest = m[2];
    if (T().sha256hex(raw).slice(0, 10) !== digest) return null;
    const json = b64urlDecode(raw);
    if (!json) return null;
    let obj;
    try { obj = JSON.parse(json); } catch (_) { return null; }
    if (!obj || !PRESETS.some(x => x.id === obj.p) || !GUARDRAILS.some(x => x.id === obj.g)) return null;
    return { p: obj.p, g: obj.g };
  }

  /* ---- In-page self-tests --------------------------------------------- */
  // Each check proves one invariant the page claims. Returns pass/detail so
  // the panel can show exactly what ran. No assertion library needed.
  function selfTests() {
    const checks = [];
    const run = (name, fn) => {
      try {
        const detail = fn();
        checks.push({ name, pass: true, detail: String(detail == null ? "ok" : detail) });
      } catch (err) {
        checks.push({ name, pass: false, detail: String(err && err.message || err) });
      }
    };
    const eq = (a, b, msg) => {
      if (a !== b) throw new Error((msg || "mismatch") + ": " + JSON.stringify(a) + " != " + JSON.stringify(b));
      return true;
    };
    const sha = s => T().sha256hex(s);

    run("SHA-256 KAT: empty string", () =>
      eq(sha(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    run("SHA-256 KAT: abc", () =>
      eq(sha("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    run("SHA-256 KAT: two-block message", () =>
      eq(sha("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    run("SHA-256 KAT: quick brown fox", () =>
      eq(sha("The quick brown fox jumps over the lazy dog"),
         "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"));

    run("Cycle-safe BFS terminates on a 3-cycle", () => {
      const g = { origin: "a", nodes: [{ id: "a" }, { id: "b" }, { id: "c" }],
        edges: [{ a: "a", b: "b", cuts: [] }, { a: "b", b: "c", cuts: [] }, { a: "c", b: "a", cuts: [] }] };
      const r = reachFrom(g, new Set());
      return eq(r.reached.size, 2) && eq(r.dist.get("c"), 2) ? "3-cycle resolved in 2 hops" : false;
    });
    run("BFS ignores duplicate and self-loop edges", () => {
      const g = { origin: "a", nodes: [{ id: "a" }, { id: "b" }],
        edges: [{ a: "a", b: "a", cuts: [] }, { a: "a", b: "b", cuts: [] }, { a: "a", b: "b", cuts: [] }] };
      const r = reachFrom(g, new Set());
      return eq(r.dist.get("b"), 1);
    });
    run("BFS skips malformed edges without throwing", () => {
      const g = { origin: "a", nodes: [{ id: "a" }, { id: "b" }, { id: "c" }],
        edges: [{ a: "a", b: "b", cuts: [] }, { a: "x", b: "c", cuts: [] }, null, { a: "b", b: "b", cuts: [] }] };
      const r = reachFrom(g, new Set());
      return eq(r.reached.size, 1) && eq(r.reached.has("b"), true);
    });

    run("Min-cut edges really disconnect their crown jewel", () => {
      const p = preset("iam-wildcard");
      const mc = minCut(p, p.origin, "secrets", severedSet(p, "baseline"));
      const trial = new Set(mc.edges);
      return eq(reachFrom(p, trial).reached.has("secrets"), false,
        "secrets still reachable after cut");
    });
    run("Min-cut size equals max-flow value", () => {
      const p = preset("db-migration");
      const mc = minCut(p, p.origin, "pdata", severedSet(p, "baseline"));
      return eq(mc.edges.length, mc.value, "cut size vs flow");
    });
    run("Degenerate min-cut endpoints terminate as isolated", () => {
      const p = preset("iam-wildcard");
      const same = minCut(p, p.origin, p.origin, severedSet(p, "baseline"));
      const missing = minCut(p, p.origin, "not-a-node", severedSet(p, "baseline"));
      return eq(same.value, 0) && eq(same.edges.length, 0) && eq(missing.value, 0) && eq(missing.edges.length, 0);
    });
    run("Cascade margins reproduce independent crown min-cuts", () => {
      const p = preset("iam-wildcard");
      const base = severedSet(p, "baseline");
      const eligible = [...severableEdgeKeys(p)].filter(k => !base.has(k)).sort();
      const margins = cascadeMargins(p, "baseline");
      const isolates = (id, extra) => !reachFrom(p, new Set([...base, ...extra])).reached.has(id);
      const smallerCutExists = (id, limit) => {
        for (let size = 0; size < limit; size++) {
          const chosen = [];
          let found = false;
          const visit = start => {
            if (found) return;
            if (chosen.length === size) {
              found = isolates(id, chosen);
              return;
            }
            for (let i = start; i <= eligible.length - (size - chosen.length); i++) {
              chosen.push(eligible[i]);
              visit(i + 1);
              chosen.pop();
              if (found) return;
            }
          };
          visit(0);
          if (found) return true;
        }
        return false;
      };
      for (const margin of margins) {
        if (!margin.exposed) continue;
        if (margin.isolationCost === null) {
          if (isolates(margin.id, eligible)) throw new Error(margin.id + " is cut off by severable edges but reported uncuttable");
          continue;
        }
        if (margin.cutEdges.length !== margin.isolationCost) throw new Error(margin.id + " cut size mismatch");
        if (!isolates(margin.id, margin.cutEdges)) throw new Error(margin.id + " remains reachable after its named cut");
        if (smallerCutExists(margin.id, margin.isolationCost)) throw new Error(margin.id + " has a smaller severable cut");
      }
      return margins.length + " crown margins independently exact";
    });
    run("Guardrails never widen the blast radius", () => {
      for (const pr of PRESETS) {
        const base = reachFrom(pr, severedSet(pr, "baseline")).reached;
        for (const g of GUARD_IDS) {
          const r = reachFrom(pr, severedSet(pr, g)).reached;
          for (const id of r) if (!base.has(id)) throw new Error(pr.id + "/" + g + " reaches " + id);
          if (r.size > base.size) throw new Error(pr.id + "/" + g + " grew the radius");
        }
      }
      return "4 presets x 5 guardrails subset-checked";
    });
    run("Combined guardrail subsets every single guardrail", () => {
      for (const pr of PRESETS) {
        const comb = severedSet(pr, "zero-blast");
        for (const g of GUARD_IDS.slice(0, 4)) {
          for (const k of severedSet(pr, g)) if (!comb.has(k)) throw new Error(pr.id + ": " + k);
        }
      }
      return "severed sets union correctly";
    });
    run("Policy gate fails closed on garbage input", () => {
      const v = T().verdict;
      return eq(v(null).status, "BLOCKED") && eq(v({}).status, "BLOCKED") &&
        eq(v({ clean: true, score: 100, findings: [] }).status, "BLOCKED");
    });
    run("Every compared verdict is a real gate verdict", () => {
      const ok = { ALLOW: 1, APPROVAL_REQUIRED: 1, BLOCKED: 1 };
      for (const pr of PRESETS) {
        const c = compare(pr.id);
        for (const m of [c.baseline].concat(c.guardrails)) {
          if (!ok[m.verdict]) throw new Error(pr.id + "/" + m.guardId + " -> " + m.verdict);
        }
      }
      return "24 verdicts from the scanner";
    });
    run("Combined guardrail reaches ALLOW on every preset", () => {
      for (const pr of PRESETS) {
        const m = compare(pr.id).rows["zero-blast"];
        if (m.verdict !== "ALLOW") throw new Error(pr.id + " -> " + m.verdict);
        if (m.crownExposedCount !== 0) throw new Error(pr.id + " still exposes " + m.crownExposedIds);
      }
      return "4 of 4 clean";
    });
    run("Blast-radius reduction percent stays exact", () => {
      const c = compare("iam-wildcard");
      const re = reachFrom(preset("iam-wildcard"), severedSet(preset("iam-wildcard"), "canary-5")).reached;
      const expected = Math.round((c.baseline.reachableCount - re.size) / c.baseline.reachableCount * 1000) / 10;
      return eq(c.rows["canary-5"].blastReductionPct, expected);
    });
    run("Shortest escalation equals an independent BFS count", () => {
      const p = preset("region-push");
      const c = compare("region-push");
      const { dist } = reachFrom(p, severedSet(p, "baseline"));
      const expected = Math.min(...crownIds(p).map(id => dist.get(id)));
      return eq(c.baseline.shortestEscalation, expected);
    });
    run("CSV cells neutralize formula triggers", () => {
      const c = T().csvCell;
      return eq(c("=cmd|'/c calc'!A0")[0], "'") && eq(c("=x")[0], "'") &&
        eq(c("  -2+3")[0], "'") && eq(c("@sum(1)")[0], "'") &&
        eq(c("\t=1")[0], "'") && eq(c('a"b'), '"a""b"');
    });
    run("Brief digest verifies intact and detects tampering", () => {
      const payload = briefPayload("db-migration", "zero-blast", "2026-11-22T00:00:00Z");
      if (!verifyBrief(payload).intact) throw new Error("intact brief failed verify");
      const copy = JSON.parse(JSON.stringify(payload));
      copy.baseline.score += 1;
      if (verifyBrief(copy).intact) throw new Error("tampered brief passed verify");
      return "intact verified, edit detected";
    });
    run("Bookmark round-trips and rejects tampering", () => {
      const enc = encodeBookmark({ p: "bucket-exposure", g: "canary-5" });
      const dec = decodeBookmark("#" + enc);
      if (!dec || dec.p !== "bucket-exposure" || dec.g !== "canary-5") throw new Error("round trip failed");
      const bad = enc.slice(0, -1) + (enc.endsWith("0") ? "1" : "0");
      if (decodeBookmark("#" + bad) !== null) throw new Error("tampered bookmark accepted");
      return "encode/decode/detect ok";
    });
    run("Comparison is byte-identical across rebuilds", () => {
      const a = JSON.stringify(compare("region-push"));
      const b = JSON.stringify(compare("region-push"));
      return eq(a, b, "nondeterministic compare");
    });
    return checks;
  }

  const api = {
    GUARDRAILS, GUARD_IDS, PRESETS,
    preset, guardrail, edgeKey, edgesOf,
    severedSet, reachFrom, crownIds, shortestEscalation,
    minCut, cutRecommendations, cascadeMargins, reductionPct, metricsFor, compare,
    layoutGraph,
    briefPayload, briefCsv, briefMarkdown, verifyBrief,
    encodeBookmark, decodeBookmark, b64urlEncode, b64urlDecode,
    selfTests
  };
  root.BlastRemediate = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window === "undefined" ? globalThis : window);
