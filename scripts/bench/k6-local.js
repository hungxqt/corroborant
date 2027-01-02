// Local-only k6 benchmark script for Corroborant (M6).
// Targets strictly an ephemeral loopback corro-server instance started by the caller.
// Example:
//   k6 run -e BASE_URL=http://127.0.0.1:18080 -e BOUNDARY_ID=bnd-... scripts/bench/k6-local.js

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

export const options = {
  scenarios: {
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
        { duration: "5s", target: 8 },
        { duration: "10s", target: 8 },
        { duration: "3s", target: 0 },
      ],
      startTime: "5s",
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<250", "p(99)<500"],
  },
};

export default function () {
  const h = http.get(`${BASE_URL}/healthz`);
  check(h, { "healthz 200": (r) => r.status === 200 });

  const r = http.get(`${BASE_URL}/readyz`);
  check(r, { "readyz 200": (r) => r.status === 200 });

  if (__ENV.BOUNDARY_ID) {
    // Expects 401 when unauthenticated (validates auth fast-path latency without leaking data).
    const u = http.get(`${BASE_URL}/v1/boundaries/${__ENV.BOUNDARY_ID}/findings?limit=25`, {
      responseCallback: http.expectedStatuses(401),
    });
    check(u, { "unauth findings 401": (res) => res.status === 401 });

    if (__ENV.AUTH_BEARER) {
      const a = http.get(`${BASE_URL}/v1/boundaries/${__ENV.BOUNDARY_ID}/findings?limit=25`, {
        headers: { Authorization: `Bearer ${__ENV.AUTH_BEARER}` },
      });
      check(a, { "auth findings 200": (res) => res.status === 200 });
    }
  }

  sleep(0.05);
}
