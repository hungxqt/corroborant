// Isolated PostgreSQL 16 + real `corro-server` + local EdDSA OIDC JWKS driver for M4/M6.
// Supports CORRO_PG_MODE=docker|direct (CI service containers use `direct`).
// Seeds 30 persisted synthetic findings (incl. Unicode, long text, XSS-safe literals)
// through real PostgreSQL + kernel-audited HTTP routes, runs Playwright E2E, and
// optionally runs local `k6` when CORRO_RUN_K6=1 (or unset locally).
// Zero external calls; refuses non-loopback targets and non-`corro_e2e*` DB names.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");

const pgMode = (process.env.CORRO_PG_MODE || "docker").toLowerCase();
if (pgMode !== "docker" && pgMode !== "direct") {
  throw new Error(`Unsupported CORRO_PG_MODE=${pgMode}; expected 'docker' or 'direct'`);
}
const containerName = process.env.CORRO_PG_CONTAINER || "corro-pg16-p5";
const pgPort = Number(process.env.CORRO_PG_PORT || 55432);
const serverPort = Number(process.env.CORRO_E2E_PORT || 18089);
const dbName = process.env.CORRO_E2E_DB || "corro_e2e";
if (!/^corro_e2e(?:_[a-z0-9_]+)?$/.test(dbName)) {
  throw new Error(`Refusing unsafe CORRO_E2E_DB=${dbName}; must match ^corro_e2e(_[a-z0-9_]+)?$`);
}

function assertLoopbackUrl(rawUrl, label) {
  const parsed = new URL(rawUrl);
  const host = parsed.hostname;
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") {
    throw new Error(`Refusing non-loopback ${label} host: ${host}`);
  }
  return rawUrl;
}

const adminUrl = assertLoopbackUrl(
  process.env.CORRO_PG_ADMIN_URL || `postgres://postgres:postgres_pw@127.0.0.1:${pgPort}/postgres`,
  "CORRO_PG_ADMIN_URL",
);
const migratorUrl = assertLoopbackUrl(
  process.env.CORRO_PG_MIGRATOR_URL || `postgres://corro_migrator:migrator_pw@127.0.0.1:${pgPort}/${dbName}`,
  "CORRO_PG_MIGRATOR_URL",
);
const appUrl = assertLoopbackUrl(
  process.env.CORRO_PG_APP_URL || `postgres://corro_app:app_pw@127.0.0.1:${pgPort}/${dbName}`,
  "CORRO_PG_APP_URL",
);
const serverBin =
  process.env.CORRO_SERVER_BIN ||
  path.join(repoRoot, "target", "debug", process.platform === "win32" ? "corro-server.exe" : "corro-server");
const webDistDir = process.env.CORRO_WEB_DIST_DIR || path.join(repoRoot, "web", "dist");
const runK6 = process.env.CORRO_RUN_K6 !== "0";

const bnd1 = "bnd-11111111111111111111111111111111";
const bnd2 = "bnd-22222222222222222222222222222222";
const prn1 = "prn-11111111111111111111111111111111";
const prn2 = "prn-22222222222222222222222222222222";
const eng1 = "eng-11111111111111111111111111111111";
const run1 = "run-11111111111111111111111111111111";
const fnd1 = "fnd-00000000000000000000000000000001";

function redactSecrets(text) {
  return text.replace(/postgres:\/\/[^@\s]+@/gi, "postgres://[REDACTED]@");
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function nowRfc3339() {
  return new Date().toISOString().replace(/\.(\d{3})Z$/, ".$1000Z");
}

function b64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

function rawEd25519Pub(pubKey) {
  const spki = pubKey.export({ type: "spki", format: "der" });
  return spki.subarray(spki.length - 32);
}

function makeJwt(privKey, kid, issuer, sub, expOffsetSec) {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64urlJson({ alg: "EdDSA", typ: "JWT", kid });
  const payload = b64urlJson({
    iss: issuer,
    sub,
    aud: "corro-e2e",
    iat: nowSec - 10,
    exp: nowSec + expOffsetSec,
  });
  const signingInput = `${header}.${payload}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, "utf8"), privKey);
  return `${signingInput}.${sig.toString("base64url")}`;
}

function signHttpHeaders(privKey, pubRaw, method, pq, bodyBuf) {
  const ts = nowRfc3339();
  const bodyHash = `sha256:${sha256Hex(bodyBuf)}`;
  const msg = `CORRO-HTTP-V1\n${method}\n${pq}\n${ts}\n${bodyHash}`;
  const sig = crypto.sign(null, Buffer.from(msg, "utf8"), privKey);
  return {
    "x-corro-key-pub": pubRaw.toString("base64"),
    "x-corro-timestamp": ts,
    "x-corro-signature": sig.toString("base64"),
  };
}

async function signedFetch(baseUrl, privKey, pubRaw, method, pq, bodyObj) {
  const raw = bodyObj === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(bodyObj), "utf8");
  const headers = signHttpHeaders(privKey, pubRaw, method, pq, raw);
  if (raw.length > 0) headers["content-type"] = "application/json";
  const res = await fetch(`${baseUrl}${pq}`, {
    method,
    headers,
    body: raw.length > 0 ? raw : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-JSON
  }
  return { status: res.status, json, text };
}

function spawnAsync(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d.toString();
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString();
    });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
    child.on("error", (err) => resolve({ status: 1, stdout, stderr: String(err) }));
  });
}

function runCmd(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: "utf8", ...opts });
  if (res.status !== 0) {
    throw new Error(
      redactSecrets(`${cmd} failed (exit ${res.status}):\n${res.stdout || ""}\n${res.stderr || ""}`),
    );
  }
  return res.stdout;
}

function psqlAdmin(sql) {
  if (pgMode === "direct") {
    return runCmd("psql", ["-v", "ON_ERROR_STOP=1", adminUrl], { input: sql });
  }
  return runCmd("docker", ["exec", "-i", containerName, "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres"], {
    input: sql,
  });
}

function psqlMigrator(sql) {
  if (pgMode === "direct") {
    return runCmd("psql", ["-v", "ON_ERROR_STOP=1", migratorUrl], { input: sql });
  }
  return runCmd(
    "docker",
    ["exec", "-i", containerName, "psql", "-v", "ON_ERROR_STOP=1", "-U", "corro_migrator", "-d", dbName],
    { input: sql },
  );
}

async function waitForReady(url) {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${url}/readyz`);
      if (r.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`corro-server at ${url} did not become ready in time`);
}

// 1. Recreate clean E2E database and migrate using real corro-server binary.
psqlAdmin(`DROP DATABASE IF EXISTS ${dbName};\nCREATE DATABASE ${dbName} OWNER corro_migrator;\n`);
runCmd(serverBin, ["migrate", "--migrator-url", migratorUrl, "--app-role", "corro_app"]);

// 2. Generate ephemeral Ed25519 keys for admin HTTP signing & OIDC JWKS.
const adminKp = crypto.generateKeyPairSync("ed25519");
const adminPubRaw = rawEd25519Pub(adminKp.publicKey);
const adminKeyFp = `sha256:${sha256Hex(adminPubRaw)}`;

const oidcKp = crypto.generateKeyPairSync("ed25519");
const oidcPubRaw = rawEd25519Pub(oidcKp.publicKey);
const jwkKid = "e2e-ed25519-1";
const jwksBody = JSON.stringify({
  keys: [{ kty: "OKP", crv: "Ed25519", kid: jwkKid, x: oidcPubRaw.toString("base64url") }],
});

const jwksServer = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(jwksBody);
});
await new Promise((resolve) => jwksServer.listen(0, "127.0.0.1", resolve));
const jwksPort = jwksServer.address().port;
const issuer = `http://127.0.0.1:${jwksPort}`;
const jwksUrl = `${issuer}/.well-known/jwks.json`;

// 3. Bootstrap two tenants + 30 synthetic findings spanning pagination, statuses, Unicode, and long text.
const statuses = [
  "new",
  "triaging",
  "confirmed",
  "remediated",
  "accepted-not-a-problem",
  "not-reproduced",
  "reopened",
];
const findingRows = [];
for (let i = 1; i <= 30; i++) {
  const id = `fnd-${String(i).padStart(32, "0")}`;
  const kind = i % 2 === 0 ? "code.sast" : "dependency.vuln";
  const cls = i % 2 === 0 ? "actionable-first-party" : "actionable-third-party";
  const status = statuses[(i - 1) % statuses.length];
  const rem = status === "remediated" ? "fixed" : "open";
  const priority = 100 - i;
  const dedup =
    i === 1
      ? "dep:CVE-2026-0001:pkg:cargo/demo@1.0.0"
      : i === 2
        ? "sast:unicode-tiếng-việt-日本語:very_long_module_path_segment_for_responsive_layout_wrap_check.rs:12"
        : `synth:item-${String(i).padStart(3, "0")}:pkg:cargo/lib-${i}@0.${i}.0`;
  findingRows.push(
    `('${bnd1}', '${id}', '${eng1}', '${dedup}', '${kind}', '${cls}', '${status}', '${rem}', ${priority}, '${run1}', '${run1}', 1)`,
  );
}

const now = nowRfc3339();
const emptyHash = `sha256:${sha256Hex(Buffer.from("{}"))}`;
psqlMigrator(`
BEGIN;
SELECT set_config('app.boundary_id', '${bnd1}', true);
INSERT INTO boundary (id, kind, install_key_fp, created_at) VALUES ('${bnd1}', 'team', 'e2e-fp-1', '${now}');
INSERT INTO principal (boundary_id, id, kind, display_name, created_at) VALUES ('${bnd1}', '${prn1}', 'human', 'e2e-admin', '${now}');
INSERT INTO credential (boundary_id, key_sha256, principal_id, kind, created_at) VALUES ('${bnd1}', '${adminKeyFp}', '${prn1}', 'local-key', '${now}');
INSERT INTO role_binding (boundary_id, principal_id, role) VALUES ('${bnd1}', '${prn1}', 'administrator');
INSERT INTO engagement (boundary_id, id, slug, status, version, policy_jcs, policy_sha256, created_at)
  VALUES ('${bnd1}', '${eng1}', 'e2e-primary', 'active', 1, '{}', '${emptyHash}', '${now}');
INSERT INTO scan_run (boundary_id, id, engagement_id, ordinal, target, status, admitted_at, finished_at, coverage_status)
  VALUES ('${bnd1}', '${run1}', '${eng1}', 1, '/e2e/repo', 'completed', '${now}', '${now}', 'complete');
INSERT INTO finding (boundary_id, id, engagement_id, dedup_key, kind, class, status, remediation_status, priority_score, first_seen_run, last_seen_run, version)
  VALUES
${findingRows.join(",\n")};
COMMIT;
BEGIN;
SELECT set_config('app.boundary_id', '${bnd2}', true);
INSERT INTO boundary (id, kind, install_key_fp, created_at) VALUES ('${bnd2}', 'team', 'e2e-fp-2', '${now}');
INSERT INTO principal (boundary_id, id, kind, display_name, created_at) VALUES ('${bnd2}', '${prn2}', 'human', 'e2e-other', '${now}');
COMMIT;
`);

// 4. Write temp corro.toml pointing web_dist_dir at web/dist and start real corro-server.
const tmpDir = fs.mkdtempSync(path.join(process.env.TEMP || "/tmp", "corro-e2e-"));
const cfgPath = path.join(tmpDir, "server.toml");
const webDistEsc = webDistDir.replace(/\\/g, "/");
fs.writeFileSync(
  cfgPath,
  `[server]\nbind = "127.0.0.1:${serverPort}"\nmax_body_bytes = 16777216\nweb_dist_dir = "${webDistEsc}"\n`,
);

const serverProc = spawn(
  serverBin,
  [
    "--config",
    cfgPath,
    "serve",
    "--database-url",
    appUrl,
    "--oidc-jwks-url",
    jwksUrl,
    "--oidc-issuer",
    issuer,
    "--oidc-audience",
    "corro-e2e",
  ],
  { stdio: ["ignore", "pipe", "pipe"] },
);
let serverLogs = "";
serverProc.stdout.on("data", (d) => {
  serverLogs += d.toString();
});
serverProc.stderr.on("data", (d) => {
  serverLogs += d.toString();
});

const baseUrl = `http://127.0.0.1:${serverPort}`;
try {
  await waitForReady(baseUrl);

  // 5. Seed real kernel-audited records through signed corro-server HTTP APIs.
  const mustOk = async (method, pq, body, expected = [200, 201, 202]) => {
    const r = await signedFetch(baseUrl, adminKp.privateKey, adminPubRaw, method, pq, body);
    assert.ok(
      expected.includes(r.status),
      `${method} ${pq} returned ${r.status} (expected ${expected}): ${redactSecrets(r.text)}`,
    );
    return r.json;
  };

  await mustOk("POST", `/v1/boundaries/${bnd1}/aup/accept`, { version: "1" }, [200]);
  await mustOk("POST", `/v1/boundaries/${bnd1}/oidc-links`, {
    issuer,
    subject: "e2e-admin-sub",
    principal: prn1,
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/projects`, {
    slug: "demo-app",
    display_name: "Demo App — Kiểm thử UTF-8 日本語",
    default_branch: "main",
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/findings/${fnd1}/comment`, {
    body: "Synthetic triage note (Tiếng Việt) <script>window.__xss=1</script> " + "longtoken".repeat(12),
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/findings/${fnd1}/assign`, {
    expected_version: 1,
    assignee: prn1,
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/findings/${fnd1}/reachability`, {
    purl: "pkg:cargo/demo@1.0.0",
    status: "undecided",
    undecided_reason: "incomplete-coverage",
    cache_key_sha256: `sha256:${sha256Hex(Buffer.from("reach-key-1"))}`,
    coverage_complete: false,
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/claims`, {
    engagement: eng1,
    payload: {
      kind: "investigation-note",
      finding_id: fnd1,
      note: "E2E claim note",
    },
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/detections`, {
    engagement_id: eng1,
    source_event_id: "det-e2e-1",
    event_kind: "synthetic.alert",
    severity: "medium",
    payload: { rule: "demo-rule", host: "lab-1" },
    occurred_at: now,
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/incidents`, {
    engagement_id: eng1,
    storm_limit: 50,
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/fleet/rollouts`, {
    current_version: "0.1.0",
    target_version: "0.2.0",
    version_floor: "0.1.0",
    canary_groups: ["canary"],
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/governance/holds`, {
    subject_kind: "engagement",
    subject_id: eng1,
    reason: "e2e-retention-check",
  });
  await mustOk("POST", `/v1/boundaries/${bnd1}/reports/render`, {
    engagement: eng1,
    format: "json",
    locale: "en-US",
    tz_offset: "+00:00",
  });

  // 6. Mint valid & expired EdDSA OIDC JWTs and run Playwright E2E (zero token logging).
  const adminJwt = makeJwt(oidcKp.privateKey, jwkKid, issuer, "e2e-admin-sub", 3600);
  const expiredJwt = makeJwt(oidcKp.privateKey, jwkKid, issuer, "e2e-admin-sub", -600);

  const e2eRes = await spawnAsync(
    process.platform === "win32" ? "cmd.exe" : "npm",
    process.platform === "win32" ? ["/c", "npm", "run", "test:e2e"] : ["run", "test:e2e"],
    {
      cwd: path.join(repoRoot, "web"),
      env: {
        ...process.env,
        CORRO_E2E_URL: baseUrl,
        CORRO_E2E_BOUNDARY: bnd1,
        CORRO_E2E_ADMIN_JWT: adminJwt,
        CORRO_E2E_EXPIRED_JWT: expiredJwt,
        CORRO_E2E_OTHER_BOUNDARY: bnd2,
      },
    },
  );
  console.log(e2eRes.stdout);
  if (e2eRes.status !== 0) {
    console.error(redactSecrets(e2eRes.stderr));
    console.error("SERVER LOGS:\n" + redactSecrets(serverLogs));
    process.exitCode = e2eRes.status || 1;
  } else if (runK6) {
    const k6Res = await spawnAsync(
      "k6",
      [
        "run",
        "-e",
        `BASE_URL=${baseUrl}`,
        "-e",
        `BOUNDARY_ID=${bnd1}`,
        "-e",
        `AUTH_BEARER=${adminJwt}`,
        path.join(repoRoot, "scripts", "bench", "k6-local.js"),
      ],
      {},
    );
    console.log(k6Res.stdout);
    if (k6Res.status !== 0) {
      console.error(redactSecrets(k6Res.stderr));
      process.exitCode = k6Res.status || 1;
    }
  }
} finally {
  serverProc.kill();
  jwksServer.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
