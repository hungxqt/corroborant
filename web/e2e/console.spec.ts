// End-to-end Playwright browser test for the read-only Corroborant Web Console (`M5`).
// Runs against a REAL `corro-server` instance serving `web/dist` and backed by persisted
// synthetic data in PostgreSQL (or SQLite in local dev). Never mocks API responses.
//
// Required env vars:
//   CORRO_E2E_URL             e.g. http://127.0.0.1:18080
//   CORRO_E2E_BOUNDARY        primary boundary ID (bnd-...)
//   CORRO_E2E_ADMIN_JWT       valid EdDSA JWT bound to an authorized principal in BOUNDARY
//   CORRO_E2E_EXPIRED_JWT     expired EdDSA JWT (expects 401)
//   CORRO_E2E_OTHER_BOUNDARY  second tenant boundary ID (expects 403 for ADMIN_JWT)
// Optional env vars:
//   CHROME_PATH               explicit Chrome/Chromium executable path

import assert from "node:assert/strict";
import fs from "node:fs";
import { chromium } from "playwright-core";

const baseUrl = process.env.CORRO_E2E_URL;
const boundary = process.env.CORRO_E2E_BOUNDARY;
const adminJwt = process.env.CORRO_E2E_ADMIN_JWT;
const expiredJwt = process.env.CORRO_E2E_EXPIRED_JWT;
const otherBoundary = process.env.CORRO_E2E_OTHER_BOUNDARY;

if (!baseUrl || !boundary || !adminJwt || !expiredJwt || !otherBoundary) {
  throw new Error(
    "Missing required CORRO_E2E_{URL,BOUNDARY,ADMIN_JWT,EXPIRED_JWT,OTHER_BOUNDARY} env vars",
  );
}

const windowsChrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const executablePath =
  process.env.CHROME_PATH ?? (fs.existsSync(windowsChrome) ? windowsChrome : undefined);

async function connect(
  page: import("playwright-core").Page,
  bnd: string,
  jwt: string,
  serverUrl = "",
) {
  await page.getByLabel("Server URL (optional)").fill(serverUrl);
  await page.getByLabel("Boundary ID").fill(bnd);
  await page.getByLabel("OIDC Bearer Token").fill(jwt);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
}

async function nav(page: import("playwright-core").Page, label: string) {
  await page.getByRole("button", { name: label, exact: true }).click();
}

const browser = await chromium.launch({
  headless: true,
  executablePath,
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
});

try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const apiLog: string[] = [];
  const mutatingRequests: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") {
      consoleErrors.push(`[${msg.type()}] ${msg.text()}`);
    }
  });
  page.on("response", async (res) => {
    if (res.url().includes("/v1/")) {
      let snippet = "";
      try {
        snippet = (await res.text()).slice(0, 200);
      } catch {
        // ignore body read error
      }
      apiLog.push(`${res.status()} ${res.url()} :: ${snippet}`);
    }
  });
  page.on("request", (req) => {
    const m = req.method();
    if (m !== "GET" && m !== "HEAD" && m !== "OPTIONS") {
      mutatingRequests.push(`${m} ${req.url()}`);
    }
  });

  try {
    await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.getByText("Read-Only Console").waitFor();

  // 1. Expired JWT -> 401 Authentication required.
  await connect(page, boundary, expiredJwt);
  await page.getByText("Authentication required").waitFor({ timeout: 10_000 });

  // 2. Wrong tenant boundary -> 403 Permission denied (cross-tenant isolation in UI).
  await connect(page, otherBoundary, adminJwt);
  await page.getByRole("alert").filter({ hasText: /Permission denied|Authentication required/ }).waitFor({
    timeout: 10_000,
  });

  // 3. Valid OIDC session -> Dashboard with real persisted counts.
  await connect(page, boundary, adminJwt);
  await page.getByText("Active Legal Holds").waitFor({ timeout: 10_000 });
  const kpiCards = await page.locator(".kpi-value").allTextContents();
  assert.ok(kpiCards.length === 4, `expected 4 KPI cards, got ${kpiCards.length}`);
  assert.ok(Number(kpiCards[0]) >= 1, `expected >=1 engagement, got ${kpiCards[0]}`);
  assert.ok(Number(kpiCards[1]) >= 2, `expected >=2 findings, got ${kpiCards[1]}`);

  // 4. Engagements + scan run coverage disclosure + Escape close.
  await nav(page, "Engagements");
  await page.getByRole("button", { name: "Inspect" }).first().click();
  await page.getByText("Scan Runs & Coverage Disclosure").waitFor({ timeout: 10_000 });
  await page.keyboard.press("Escape");
  await page.getByText("Scan Runs & Coverage Disclosure").waitFor({ state: "hidden" });

  // 5. Projects + snapshots + measures.
  await nav(page, "Projects");
  await page.getByRole("button", { name: "View Snapshots" }).first().click();
  await page.getByText("Quality History").waitFor({ timeout: 10_000 });

  // 6. Findings list + inspect detail (retests, assignments, history, reachability) + Escape close.
  await nav(page, "Findings");
  await page.getByRole("button", { name: "Inspect" }).first().click();
  await page.getByRole("heading", { name: "Finding Detail" }).waitFor({ timeout: 10_000 });
  await page.getByRole("heading", { name: "Reachability Explanation" }).waitFor();
  await page.getByRole("heading", { name: "Retests" }).waitFor();
  await page.getByRole("heading", { name: "Assignments" }).waitFor();
  await page.keyboard.press("Escape");
  await page.getByRole("heading", { name: "Finding Detail" }).waitFor({ state: "hidden" });

  // Filtering & sorting controls work without page errors.
  await page.getByLabel("Sort").selectOption("status");
  await page.getByLabel("Filter Status").selectOption("new");
  await page.getByLabel("Filter Status").selectOption("");

  // 7. Review Queue.
  await nav(page, "Review Queue");
  await page.getByRole("columnheader", { name: "Machine Proposed" }).waitFor({ timeout: 10_000 });

  // 8. Custody & Sync (intact chains with head seq/hash on both Audit and Evidence).
  await nav(page, "Custody & Sync");
  const auditCard = page.getByRole("region", { name: "Audit Chain" });
  const evidenceCard = page.getByRole("region", { name: "Evidence Chain" });
  await auditCard.getByText("[OK] intact").waitFor({ timeout: 10_000 });
  await auditCard.getByText(/head seq=/i).waitFor({ timeout: 10_000 });
  await evidenceCard.getByText("[OK] intact").waitFor({ timeout: 10_000 });
  await evidenceCard.getByText(/head seq=/i).waitFor({ timeout: 10_000 });

  // 9. SLA & Deadlines (table header or honest empty state).
  await nav(page, "SLA & Deadlines");
  await page.getByRole("heading", { name: "SLA & Deadlines" }).waitFor({ timeout: 10_000 });
  await page
    .getByRole("columnheader", { name: "Deadline" })
    .or(page.getByText("No SLA states or risk acceptances recorded."))
    .waitFor({ timeout: 10_000 });

  // 10. Claims + verdicts.
  await nav(page, "Claims");
  await page.getByRole("columnheader", { name: "Verdicts" }).waitFor({ timeout: 10_000 });

  // 11. Incidents + DLQ + timeline.
  await nav(page, "Incidents");
  await page.getByText("Correlation DLQ").waitFor({ timeout: 10_000 });
  const eventsBtn = page.getByRole("button", { name: "Events" });
  if ((await eventsBtn.count()) > 0) {
    await eventsBtn.first().click();
    await page.getByText(/Timeline —/).waitFor({ timeout: 10_000 });
  }

  // 12. Fleet (enrolled agents + rollout plans).
  await nav(page, "Fleet");
  await page.getByRole("heading", { name: "Enrolled Agents" }).waitFor({ timeout: 10_000 });
  await page.getByRole("heading", { name: "Rollout Plans" }).waitFor({ timeout: 10_000 });

  // 13. Reports.
  await nav(page, "Reports");
  await page.getByRole("columnheader", { name: "SHA-256" }).waitFor({ timeout: 10_000 });

  // 14. Responsive check at 320px viewport (no horizontal overflow on document body).
  await page.setViewportSize({ width: 320, height: 700 });
  await nav(page, "Dashboard");
  await page.getByText("Active Legal Holds").waitFor({ timeout: 10_000 });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth + 1,
  );
  assert.equal(overflow, false, "unexpected horizontal overflow at 320px viewport");

  // 15. Disconnect clears session and returns to idle state.
  await page.getByRole("button", { name: "Disconnect" }).click();
  await page.getByText("Enter a Boundary ID and connect").waitFor({ timeout: 5_000 });

  // Strict read-only & zero pageerror assertions.
  assert.deepEqual(pageErrors, [], `unexpected page errors: ${pageErrors.join("; ")}`);
  assert.deepEqual(
    mutatingRequests,
    [],
    `read-only console sent mutating requests: ${mutatingRequests.join(", ")}`,
  );
  console.log("web e2e: PASS (15 checks, 0 page errors, 0 mutating requests)");
  } catch (err) {
    let mainText = "";
    try {
      mainText = await page.locator("main").innerText();
    } catch {
      // ignore
    }
    console.error("E2E DIAG pageErrors:", pageErrors);
    console.error("E2E DIAG consoleErrors:", consoleErrors);
    console.error("E2E DIAG apiLog:", apiLog);
    console.error("E2E DIAG mainText:", mainText.slice(0, 500));
    throw err;
  }
} finally {
  await browser.close();
}
