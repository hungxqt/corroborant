// Local-only k6 benchmark script for Corroborant (M6).
// Targets strictly an ephemeral loopback corro-server instance started by the caller.
// Configurable env vars:
//   BASE_URL        http://127.0.0.1:18089 (loopback only)
//   BOUNDARY_ID     bnd-...
//   AUTH_BEARER     EdDSA JWT for authenticated endpoints (optional)
//   BENCH_SCENARIO  smoke | load | stress (default: load)
//   BENCH_VUS       override VUs for load/stress (optional)
//   BENCH_DURATION  override duration e.g. 20s (optional)
//   BENCH_LIMIT     findings page size (default: 50)
//   SUMMARY_OUT     path to write JSON summary via handleSummary (optional)

import http from "k6/http";
import { check, sleep } from "k6";

const BASE_URL = (__ENV.BASE_URL || "http://127.0.0.1:18080").replace(/\/+$/, "");
const urlMatch = /^https?:\/\/([^/?#]+)/i.exec(BASE_URL);
if (!urlMatch) {
  throw new Error(`Invalid BASE_URL: ${BASE_URL}`);
}
const authority = urlMatch[1];
if (authority.includes("@")) {
  throw new Error(`Refusing BASE_URL with embedded userinfo: ${BASE_URL}`);
}
const parsedHost = authority.startsWith("[")
  ? authority.slice(0, authority.indexOf("]") + 1)
  : authority.split(":")[0];
if (parsedHost !== "127.0.0.1" && parsedHost !== "localhost" && parsedHost !== "[::1]") {
  throw new Error(`Refusing non-loopback target host: ${parsedHost}`);
}

const SCENARIO = (__ENV.BENCH_SCENARIO || "load").toLowerCase();
const LIMIT = Number(__ENV.BENCH_LIMIT || 50);
const CUSTOM_VUS = __ENV.BENCH_VUS ? Number(__ENV.BENCH_VUS) : null;
const CUSTOM_DURATION = __ENV.BENCH_DURATION || null;

function buildScenarios() {
  if (SCENARIO === "smoke") {
    return {
      smoke: {
        executor: "constant-vus",
        vus: CUSTOM_VUS || 1,
        duration: CUSTOM_DURATION || "5s",
      },
    };
  }
  if (SCENARIO === "stress") {
    const peak = CUSTOM_VUS || 24;
    return {
      stress: {
        executor: "ramping-vus",
        startVUs: 2,
        stages: [
          { duration: "5s", target: Math.max(4, Math.floor(peak / 2)) },
          { duration: CUSTOM_DURATION || "15s", target: peak },
          { duration: "5s", target: 0 },
        ],
      },
    };
  }
  const vus = CUSTOM_VUS || 8;
  return {
    baseline: {
      executor: "constant-vus",
      vus: 1,
      duration: "5s",
      startTime: "0s",
    },
    ramp: {
      executor: "ramping-vus",
      startVUs: 2,
      stages: [
        { duration: "5s", target: vus },
        { duration: CUSTOM_DURATION || "15s", target: vus },
        { duration: "3s", target: 0 },
      ],
      startTime: "5s",
    },
  };
}

export const options = {
  summaryTrendStats: ["avg", "min", "med", "max", "p(90)", "p(95)", "p(99)"],
  scenarios: buildScenarios(),
  thresholds: {
    http_req_failed: ["rate<0.01"],
    "http_req_duration{endpoint:healthz}": ["p(95)<50", "p(99)<150"],
    "http_req_duration{endpoint:readyz}": ["p(95)<100", "p(99)<250"],
    "http_req_duration{endpoint:unauth_findings}": ["p(95)<100", "p(99)<250"],
    "http_req_duration{endpoint:auth_findings_p1}": ["p(95)<250", "p(99)<500"],
    "http_req_duration{endpoint:auth_findings_p2}": ["p(95)<250", "p(99)<500"],
    "http_req_duration{endpoint:auth_summary}": ["p(95)<250", "p(99)<500"],
  },
};

function parseJsonSafe(res) {
  try {
    return res.json();
  } catch {
    return null;
  }
}

export default function () {
  const h = http.get(`${BASE_URL}/healthz`, { tags: { endpoint: "healthz" } });
  check(h, { "healthz 200": (r) => r.status === 200 });

  const r = http.get(`${BASE_URL}/readyz`, { tags: { endpoint: "readyz" } });
  check(r, { "readyz 200": (r) => r.status === 200 });

  if (__ENV.BOUNDARY_ID) {
    const bnd = encodeURIComponent(__ENV.BOUNDARY_ID);
    const u = http.get(`${BASE_URL}/v1/boundaries/${bnd}/findings?limit=${LIMIT}`, {
      tags: { endpoint: "unauth_findings" },
      responseCallback: http.expectedStatuses(401),
    });
    check(u, { "unauth findings 401": (res) => res.status === 401 });

    if (__ENV.AUTH_BEARER) {
      const authHeaders = { Authorization: `Bearer ${__ENV.AUTH_BEARER}` };
      const sum = http.get(`${BASE_URL}/v1/boundaries/${bnd}/summary`, {
        headers: authHeaders,
        tags: { endpoint: "auth_summary" },
      });
      check(sum, {
        "auth summary 200": (res) => res.status === 200,
        "auth summary JSON has total_findings": (res) => {
          const j = parseJsonSafe(res);
          return j !== null && typeof j.total_findings === "number";
        },
      });

      const p1 = http.get(
        `${BASE_URL}/v1/boundaries/${bnd}/findings?sort=priority&limit=${LIMIT}`,
        { headers: authHeaders, tags: { endpoint: "auth_findings_p1" } },
      );
      const j1 = parseJsonSafe(p1);
      check(p1, {
        "auth findings p1 200": (res) => res.status === 200,
        "auth findings p1 items array": () => j1 !== null && Array.isArray(j1.items) && j1.items.length > 0,
      });

      if (j1 && typeof j1.next_cursor === "string" && j1.next_cursor.length > 0) {
        const cur = encodeURIComponent(j1.next_cursor);
        const p2 = http.get(
          `${BASE_URL}/v1/boundaries/${bnd}/findings?sort=priority&limit=${LIMIT}&cursor=${cur}`,
          { headers: authHeaders, tags: { endpoint: "auth_findings_p2" } },
        );
        const j2 = parseJsonSafe(p2);
        check(p2, {
          "auth findings p2 200": (res) => res.status === 200,
          "auth findings p2 items array": () => j2 !== null && Array.isArray(j2.items),
          "auth findings p2 no dup first id": () =>
            j2 !== null &&
            Array.isArray(j2.items) &&
            (j2.items.length === 0 || j2.items[0].id !== j1.items[0].id),
        });
      }
    }
  }

  sleep(0.02);
}

export function handleSummary(data) {
  const out = {};
  if (__ENV.SUMMARY_OUT) {
    out[__ENV.SUMMARY_OUT] = JSON.stringify(data, null, 2);
  }
  const metrics = data.metrics || {};
  const lines = [`k6-local scenario=${SCENARIO} limit=${LIMIT}`];
  for (const key of Object.keys(metrics).sort()) {
    if (key.startsWith("http_req_duration{endpoint:") || key === "http_reqs" || key === "http_req_failed") {
      const v = metrics[key].values || {};
      if (key === "http_reqs") {
        lines.push(`  ${key}: count=${v.count} rate=${Number(v.rate || 0).toFixed(2)}/s`);
      } else if (key === "http_req_failed") {
        lines.push(`  ${key}: rate=${Number(v.rate || 0).toFixed(5)}`);
      } else {
        lines.push(
          `  ${key}: p50=${Number(v.med || 0).toFixed(2)}ms p95=${Number(v["p(95)"] || 0).toFixed(2)}ms p99=${Number(v["p(99)"] || 0).toFixed(2)}ms max=${Number(v.max || 0).toFixed(2)}ms`,
        );
      }
    }
  }
  out.stdout = lines.join("\n") + "\n";
  return out;
}
