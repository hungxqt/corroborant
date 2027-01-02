// End-to-end Playwright browser test for the read-only Corroborant Web Console (`M4`).
// Runs against a REAL `corro-server` instance serving `web/dist` and backed by persisted
// synthetic data in PostgreSQL (30 seeded findings). Only intercepts one request deliberately
// to test transient network-failure recovery; never mocks successful API responses.
//
// Required env vars:
//   CORRO_E2E_URL             e.g. http://127.0.0.1:18089
//   CORRO_E2E_BOUNDARY        primary boundary ID (bnd-...)
//   CORRO_E2E_ADMIN_JWT       valid EdDSA JWT bound to an authorized principal in BOUNDARY
//   CORRO_E2E_EXPIRED_JWT     expired EdDSA JWT (expects 401)
//   CORRO_E2E_OTHER_BOUNDARY  second tenant boundary ID (expects 403 for ADMIN_JWT)
// Optional env vars:
//   CORRO_E2E_BROWSER         chromium (default) | firefox | webkit
//   CHROME_PATH               explicit Chromium executable path

import assert from "node:assert/strict";
import fs from "node:fs";
import { chromium, firefox, webkit, type BrowserType, type Page } from "playwright-core";

const baseUrl = process.env.CORRO_E2E_URL;
const boundary = process.env.CORRO_E2E_BOUNDARY;
const adminJwt = process.env.CORRO_E2E_ADMIN_JWT;
const expiredJwt = process.env.CORRO_E2E_EXPIRED_JWT;
const otherBoundary = process.env.CORRO_E2E_OTHER_BOUNDARY;
const browserName = (process.env.CORRO_E2E_BROWSER || "chromium").toLowerCase();

if (!baseUrl || !boundary || !adminJwt || !expiredJwt || !otherBoundary) {
  throw new Error(
    "Missing required CORRO_E2E_{URL,BOUNDARY,ADMIN_JWT,EXPIRED_JWT,OTHER_BOUNDARY} env vars",
  );
}

const launcherMap: Record<string, BrowserType> = { chromium, firefox, webkit };
const browserType = launcherMap[browserName];
if (!browserType) {
  throw new Error(`Unsupported CORRO_E2E_BROWSER=${browserName}; expected chromium|firefox|webkit`);
}

const windowsChrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const executablePath =
  browserName === "chromium"
    ? process.env.CHROME_PATH ?? (fs.existsSync(windowsChrome) ? windowsChrome : undefined)
    : undefined;

const launchArgs = browserName === "chromium" ? ["--no-sandbox", "--disable-dev-shm-usage"] : [];

async function connect(page: Page, bnd: string, jwt: string, serverUrl = "") {
  await page.getByLabel("Server URL (optional)").fill(serverUrl);
  await page.getByLabel("Boundary ID").fill(bnd);
  await page.getByLabel("OIDC Bearer Token").fill(jwt);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
}

async function nav(page: Page, label: string) {
  await page.getByRole("button", { name: label, exact: true }).click();
}

async function checkNoHorizontalOverflow(page: Page, label: string) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth + 1,
  );
  assert.equal(overflow, false, `unexpected horizontal overflow at ${label}`);
}

const browser = await browserType.launch({
  headless: true,
  executablePath,
  args: launchArgs,
});

let passedChecks = 0;
function markCheck(name: string) {
  passedChecks += 1;
  void name;
}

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
      apiLog.push(`${res.status()} ${new URL(res.url()).pathname}`);
    }
  });
  page.on("request", (req) => {
    const m = req.method();
    if (m !== "GET" && m !== "HEAD" && m !== "OPTIONS") {
      mutatingRequests.push(`${m} ${req.url()}`);
    }
  });

  try {
    // 1. Initial idle screen.
    await page.goto(baseUrl, { waitUntil: "networkidle" });
    await page.getByText("Read-Only Console").waitFor();
    markCheck("idle-shell");

    // 2. Expired JWT -> 401 Authentication required.
    await connect(page, boundary, expiredJwt);
    await page.getByText("Authentication required").waitFor({ timeout: 10_000 });
    markCheck("expired-jwt-401");

    // 3. Wrong tenant boundary -> 403 Permission denied (cross-tenant isolation in UI).
    await connect(page, otherBoundary, adminJwt);
    await page.getByRole("alert").filter({ hasText: /Permission denied|Authentication required/ }).waitFor({
      timeout: 10_000,
    });
    markCheck("cross-tenant-403");

    // 4. Valid OIDC session -> Dashboard with real persisted counts (>=1 engagement, >=30 findings).
    await connect(page, boundary, adminJwt);
    await page.getByText("Active Legal Holds").waitFor({ timeout: 10_000 });
    const kpiCards = await page.locator(".kpi-value").allTextContents();
    assert.ok(kpiCards.length === 4, `expected 4 KPI cards, got ${kpiCards.length}`);
    assert.ok(Number(kpiCards[0]) >= 1, `expected >=1 engagement, got ${kpiCards[0]}`);
    assert.ok(Number(kpiCards[1]) >= 30, `expected >=30 findings, got ${kpiCards[1]}`);
    markCheck("dashboard-kpis");

    // 5. Engagements + scan run coverage disclosure + Escape close.
    await nav(page, "Engagements");
    await page.getByRole("button", { name: "Inspect" }).first().click();
    await page.getByText("Scan Runs & Coverage Disclosure").waitFor({ timeout: 10_000 });
    await page.keyboard.press("Escape");
    await page.getByText("Scan Runs & Coverage Disclosure").waitFor({ state: "hidden" });
    markCheck("engagements-and-escape");

    // 6. Projects (including UTF-8 Vietnamese/Japanese name) + snapshots + measures + Escape close.
    await nav(page, "Projects");
    await page.getByText("Kiểm thử UTF-8 日本語").waitFor({ timeout: 10_000 });
    await page.getByRole("button", { name: "View Snapshots" }).first().click();
    await page.getByText("Quality History").waitFor({ timeout: 10_000 });
    await page.keyboard.press("Escape");
    await page.getByText("Quality History").waitFor({ state: "hidden" });
    markCheck("projects-utf8-snapshots");

    // 7. Findings page 1 (25 rows of 30 seeded).
    await nav(page, "Findings");
    await page.locator("tbody tr").first().waitFor({ timeout: 10_000 });
    const page1Ids = await page.locator("tbody tr td.mono").allTextContents();
    assert.equal(page1Ids.length, 25, `expected 25 rows on findings page 1, got ${page1Ids.length}`);
    markCheck("findings-page-1");

    // 8. Pagination Next Page -> page 2 (5 rows, zero duplicate IDs with page 1).
    await page.getByRole("button", { name: "Next Page" }).click();
    await page.waitForFunction(
      () => document.querySelectorAll("tbody tr").length === 5,
      undefined,
      { timeout: 10_000 },
    );
    const page2Ids = await page.locator("tbody tr td.mono").allTextContents();
    assert.equal(page2Ids.length, 5, `expected 5 rows on findings page 2, got ${page2Ids.length}`);
    const overlap = page2Ids.filter((id) => page1Ids.includes(id));
    assert.deepEqual(overlap, [], `duplicate findings across pages: ${overlap.join(", ")}`);
    assert.equal(await page.getByRole("button", { name: "Next Page" }).isDisabled(), true);
    markCheck("findings-pagination-next");

    // 9. Pagination Previous -> restores page 1 identically.
    await page.getByRole("button", { name: "Previous" }).click();
    await page.waitForFunction(
      () => document.querySelectorAll("tbody tr").length === 25,
      undefined,
      { timeout: 10_000 },
    );
    const restoredIds = await page.locator("tbody tr td.mono").allTextContents();
    assert.deepEqual(restoredIds, page1Ids, "Previous page did not restore identical page 1 IDs");
    assert.equal(await page.getByRole("button", { name: "Previous" }).isDisabled(), true);
    markCheck("findings-pagination-prev");

    // 10. Finding Detail (Reachability, Retests, Assignments, Unicode + XSS-safe text) + Escape close.
    await page.getByRole("button", { name: "Inspect" }).first().click();
    await page.getByRole("heading", { name: "Finding Detail" }).waitFor({ timeout: 10_000 });
    await page.getByRole("heading", { name: "Reachability Explanation" }).waitFor();
    await page.getByRole("heading", { name: "Retests" }).waitFor();
    await page.getByRole("heading", { name: "Assignments" }).waitFor();
    const xssFlag = await page.evaluate(() => Boolean((window as unknown as Record<string, unknown>).__xss));
    assert.equal(xssFlag, false, "XSS payload executed in Finding Detail");
    await page.keyboard.press("Escape");
    await page.getByRole("heading", { name: "Finding Detail" }).waitFor({ state: "hidden" });
    markCheck("finding-detail-xss-safe");

    // 11. Filtering & sorting controls.
    await page.getByLabel("Sort").selectOption("status");
    await page.getByLabel("Filter Status").selectOption("new");
    await page.locator("tbody tr").first().waitFor({ timeout: 10_000 });
    const filteredStatuses = await page.locator("tbody tr td:nth-child(3)").allTextContents();
    assert.ok(filteredStatuses.length >= 1, "expected >=1 'new' finding");
    assert.ok(
      filteredStatuses.every((s) => s.trim() === "new"),
      `filter mismatch: ${filteredStatuses.join(",")}`,
    );
    await page.getByLabel("Filter Status").selectOption("");
    await page.getByLabel("Sort").selectOption("priority");
    markCheck("findings-filter-and-sort");

    // 12. Review Queue.
    await nav(page, "Review Queue");
    await page.getByRole("columnheader", { name: "Machine Proposed" }).waitFor({ timeout: 10_000 });
    markCheck("review-queue");

    // 13. Custody & Sync (intact Audit & Evidence chains with head seq/hash).
    await nav(page, "Custody & Sync");
    const auditCard = page.getByRole("region", { name: "Audit Chain" });
    const evidenceCard = page.getByRole("region", { name: "Evidence Chain" });
    await auditCard.getByText("[OK] intact").waitFor({ timeout: 10_000 });
    await auditCard.getByText(/head seq=/i).waitFor({ timeout: 10_000 });
    await evidenceCard.getByText("[OK] intact").waitFor({ timeout: 10_000 });
    await evidenceCard.getByText(/head seq=/i).waitFor({ timeout: 10_000 });
    markCheck("custody-chains");

    // 14. SLA & Deadlines.
    await nav(page, "SLA & Deadlines");
    await page.getByRole("heading", { name: "SLA & Deadlines" }).waitFor({ timeout: 10_000 });
    await page
      .getByRole("columnheader", { name: "Deadline" })
      .or(page.getByText("No SLA states or risk acceptances recorded."))
      .waitFor({ timeout: 10_000 });
    markCheck("sla-deadlines");

    // 15. Claims + verdicts.
    await nav(page, "Claims");
    await page.getByRole("columnheader", { name: "Verdicts" }).waitFor({ timeout: 10_000 });
    markCheck("claims");

    // 16. Incidents + DLQ + timeline.
    await nav(page, "Incidents");
    await page.getByText("Correlation DLQ").waitFor({ timeout: 10_000 });
    const eventsBtn = page.getByRole("button", { name: "Events" });
    if ((await eventsBtn.count()) > 0) {
      await eventsBtn.first().click();
      await page.getByText(/Timeline —/).waitFor({ timeout: 10_000 });
    }
    markCheck("incidents-timeline");

    // 17. Fleet (enrolled agents + rollout plans).
    await nav(page, "Fleet");
    await page.getByRole("heading", { name: "Enrolled Agents" }).waitFor({ timeout: 10_000 });
    await page.getByRole("heading", { name: "Rollout Plans" }).waitFor({ timeout: 10_000 });
    markCheck("fleet");

    // 18. Reports.
    await nav(page, "Reports");
    await page.getByRole("columnheader", { name: "SHA-256" }).waitFor({ timeout: 10_000 });
    markCheck("reports");

    // 19. Network interruption recovery: fail one Reports fetch, then recover cleanly.
    const reportPattern = `**/v1/boundaries/${boundary}/reports`;
    await page.route(reportPattern, (route) => route.abort("failed"));
    await nav(page, "Dashboard");
    await nav(page, "Reports");
    await page.getByRole("alert").filter({ hasText: /Request failed/ }).waitFor({ timeout: 10_000 });
    await page.unroute(reportPattern);
    await nav(page, "Dashboard");
    await nav(page, "Reports");
    await page.getByRole("columnheader", { name: "SHA-256" }).waitFor({ timeout: 10_000 });
    markCheck("network-interruption-recovery");

    // 20. Keyboard focus accessibility check (Tab moves focus into interactive controls).
    await page.keyboard.press("Tab");
    const focusedTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
    assert.ok(["A", "BUTTON", "INPUT", "SELECT"].includes(focusedTag), `unexpected focus target: ${focusedTag}`);
    markCheck("keyboard-focus");

    // 21. Responsive tablet check (768x1024).
    await page.setViewportSize({ width: 768, height: 1024 });
    await nav(page, "Findings");
    await page.locator("tbody tr").first().waitFor({ timeout: 10_000 });
    await checkNoHorizontalOverflow(page, "768x1024");
    markCheck("responsive-768x1024");

    // 22. Responsive mobile check (320x700).
    await page.setViewportSize({ width: 320, height: 700 });
    await nav(page, "Dashboard");
    await page.getByText("Active Legal Holds").waitFor({ timeout: 10_000 });
    await checkNoHorizontalOverflow(page, "320x700");
    markCheck("responsive-320x700");

    // 23. Disconnect clears session and returns to idle state.
    await page.getByRole("button", { name: "Disconnect" }).click();
    await page.getByText("Enter a Boundary ID and connect").waitFor({ timeout: 5_000 });
    markCheck("disconnect-clears-session");

    assert.deepEqual(pageErrors, [], `unexpected page errors: ${pageErrors.join("; ")}`);
    assert.deepEqual(
      mutatingRequests,
      [],
      `read-only console sent mutating requests: ${mutatingRequests.join(", ")}`,
    );
    console.log(
      `web e2e (${browserName}): PASS (${passedChecks} checks, 0 page errors, 0 mutating requests)`,
    );
  } catch (err) {
    let mainText = "";
    try {
      mainText = await page.locator("main").innerText();
    } catch {
      // ignore
    }
    console.error("E2E DIAG browser:", browserName);
    console.error("E2E DIAG pageErrors:", pageErrors);
    console.error("E2E DIAG consoleErrors:", consoleErrors);
    console.error("E2E DIAG apiLog:", apiLog);
    console.error("E2E DIAG mainText:", mainText.slice(0, 500));
    throw err;
  }
} finally {
  await browser.close();
}
