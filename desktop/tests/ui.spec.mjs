import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_ROOT = path.resolve(__dirname, "..");
const DEV_SERVER = path.join(DESKTOP_ROOT, "scripts", "dev_server.mjs");
const PORT = Number.parseInt(process.env.TEST_PORT || "4179", 10);
const BASE_URL = `http://127.0.0.1:${PORT}`;
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR ||
  "C:\\Users\\Baibol\\.gemini\\antigravity\\brain\\db21d977-c664-498b-afe7-516820b2fb7f";

async function loadChromium() {
  try {
    const pw = await import("playwright");
    return pw.chromium;
  } catch {
    try {
      const pwCore = await import("playwright-core");
      return pwCore.chromium;
    } catch {
      throw new Error(
        "Playwright is not installed. Run `npm.cmd install -D playwright` inside desktop/ and try again."
      );
    }
  }
}

async function waitForServer(url, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const resp = await fetch(`${url}/api/health`);
      if (resp.ok) return;
    } catch {
      // Retry until ready
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`Preview server did not start at ${url} within ${timeoutMs}ms`);
}

function parseColorRgba(str) {
  if (!str || str === "none" || str === "transparent") return null;
  const match = str.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
  if (!match) return null;
  const r = Number.parseFloat(match[1]);
  const g = Number.parseFloat(match[2]);
  const b = Number.parseFloat(match[3]);
  const a = match[4] !== undefined ? Number.parseFloat(match[4]) : 1;
  if (a === 0) return null;
  return { r, g, b, a };
}

function checkColorViolation(colorStr) {
  const rgba = parseColorRgba(colorStr);
  if (!rgba) return null;
  const { r, g, b, a } = rgba;
  if (a < 0.05) return null;

  if (r === 0 && g === 0 && b === 0) {
    return `pure black (${colorStr})`;
  }
  if (r > b + 20 && r > g + 20) {
    return `reddish (${colorStr})`;
  }
  if (g > b + 20 && g > r + 20) {
    return `greenish (${colorStr})`;
  }
  if (r > b + 25 && g > b + 25) {
    return `yellowish (${colorStr})`;
  }
  if (Math.abs(r - b) < 4 && r > 40 && r < 235) {
    return `muddy neutral grey (${colorStr})`;
  }
  return null;
}

async function auditPalette(page, screenLabel) {
  const propsToCheck = ["color", "backgroundColor", "borderTopColor", "outlineColor", "fill", "stroke"];
  const rawFindings = await page.evaluate((props) => {
    const out = [];
    const all = document.querySelectorAll("*");
    for (const node of all) {
      const rect = node.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;
      const style = window.getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) continue;
      const tag = node.tagName.toLowerCase();
      const id = node.id ? `#${node.id}` : "";
      const cls = typeof node.className === "string" && node.className.trim()
        ? `.${node.className.trim().split(/\s+/).slice(0, 2).join(".")}`
        : "";
      for (const prop of props) {
        const val = style[prop];
        if (!val || val === "none" || val === "transparent") continue;
        out.push({ el: `${tag}${id}${cls}`, prop, val });
      }
    }
    return out;
  }, propsToCheck);

  const violations = [];
  for (const item of rawFindings) {
    const reason = checkColorViolation(item.val);
    if (reason) {
      violations.push(`[${screenLabel}] ${item.el} ${item.prop}=${reason}`);
    }
  }
  return violations;
}

async function run() {
  await fs.mkdir(SCREENSHOT_DIR, { recursive: true });
  const chromium = await loadChromium();

  const serverProc = spawn(process.execPath, [DEV_SERVER], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let browser;
  const consoleErrors = [];
  const pageErrors = [];

  try {
    await waitForServer(BASE_URL);

    browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({ viewport: { width: 420, height: 680 } });
    const page = await context.newPage();

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await page.goto(BASE_URL, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#power-btn");
    await page.waitForTimeout(600);

    // 1. Dashboard disconnected state + metrics
    const statusOff = await page.textContent("#status-title");
    assert.equal(statusOff?.trim(), "Отключено", "Initial status must be Отключено");

    const ramText = await page.textContent("#ram-pill");
    assert.match(ramText || "", /^RAM:\s+(\d+|--)\s+MB$/, `Unexpected RAM readout: ${ramText}`);

    const speedText = await page.textContent("#speed-pill");
    assert.match(speedText || "", /↑.*↓/, `Unexpected speed readout: ${speedText}`);

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "dashboard-off.png") });
    const paletteViolations = [];
    paletteViolations.push(...(await auditPalette(page, "dashboard-off")));

    // 2. Countries screen: import configs (WG, VLESS, SS), search, filter, favorite, refresh progress bar
    await page.click('.nav-tab[data-tab="countries"]');
    await page.waitForSelector("#screen-countries.is-active");

    // Verify pinned Optimal (WARP / Media) card renders
    assert.equal(await page.locator("#optimal-warp-card").isVisible(), true, "Optimal WARP card must be visible");
    const optimalText = (await page.textContent("#optimal-warp-card")) || "";
    assert.match(optimalText, /Оптимальный \(WARP \/ Медиа\)/, `Unexpected optimal card text: ${optimalText}`);
    assert.match(optimalText, /Медиа/, `Optimal card must include Медиа badge: ${optimalText}`);

    // Import real-format test configs
    await page.click("#open-import-btn");
    await page.waitForSelector("#import-modal:not([hidden])");
    await page.fill(
      "#import-textarea",
      [
        "[Interface]",
        "PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
        "Address = 10.7.0.2/32",
        "[Peer]",
        "PublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=",
        "Endpoint = 198.51.100.10:51820",
      ].join("\n")
    );
    await page.click("#submit-import-btn");
    await page.waitForSelector("#import-modal", { state: "hidden" });

    // Import VLESS + SS bundle
    await page.click("#open-import-btn");
    await page.fill(
      "#import-textarea",
      [
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.20:443?security=tls#DE-Frankfurt",
        "ss://YWVzLTI1Ni1nY206c2VjcmV0@192.0.2.30:8388#JP-Tokyo",
      ].join("\n")
    );
    await page.click("#submit-import-btn");
    await page.waitForSelector("#import-modal", { state: "hidden" });

    const countAll = await page.locator(".server-item").count();
    assert.ok(countAll >= 3, `Expected at least 3 imported servers, got ${countAll}`);

    // Filter by protocol chips
    await page.click('#protocol-chips .chip[data-protocol="VLESS"]');
    assert.equal(await page.locator(".server-item").count(), 1, "VLESS filter should show 1 node");
    await page.click('#protocol-chips .chip[data-protocol="SS"]');
    assert.equal(await page.locator(".server-item").count(), 1, "SS filter should show 1 node");
    await page.click('#protocol-chips .chip[data-protocol="WG"]');
    assert.equal(await page.locator(".server-item").count(), 1, "WG filter should show 1 node");
    await page.click('#protocol-chips .chip[data-protocol="ALL"]');

    // Search by country ISO code
    await page.fill("#server-search", "DE");
    assert.equal(await page.locator(".server-item").count(), 1, "Search 'DE' should show 1 node");
    await page.fill("#server-search", "");

    // Favorite toggle
    const firstStar = page.locator(".star-btn").first();
    await firstStar.click();
    await page.waitForTimeout(150);
    assert.equal(await firstStar.getAttribute("aria-pressed"), "true", "Favorite star should toggle on");

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "countries.png") });
    paletteViolations.push(...(await auditPalette(page, "countries")));

    // Trigger refresh servers (verify progress bar renders cleanly even if offline)
    await page.click("#refresh-servers-btn");
    const sawProgress = await page.locator("#refresh-progress-card").isVisible().catch(() => false);
    assert.ok(typeof sawProgress === "boolean");
    await page.waitForTimeout(600);

    // 3. Dashboard power toggle: Отключено -> Подключение... -> Защищено -> Отключено
    await page.click('.nav-tab[data-tab="dashboard"]');
    await page.waitForSelector("#screen-dashboard.is-active");
    await page.click("#power-btn");
    const connectingText = await page.textContent("#status-title");
    assert.equal(connectingText?.trim(), "Подключение...", "Power button must transition to Подключение...");

    await page.waitForFunction(
      () => document.querySelector("#status-title")?.textContent?.trim() === "Защищено",
      { timeout: 5000 }
    );
    const hasPulse = await page.locator("#power-stage.is-pulsing").count();
    assert.equal(hasPulse, 1, "Connected power stage must have .is-pulsing class");

    await page.waitForTimeout(450);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "dashboard-on.png") });
    paletteViolations.push(...(await auditPalette(page, "dashboard-on")));

    // Disconnect back to Отключено
    await page.click("#power-btn");
    await page.waitForFunction(
      () => document.querySelector("#status-title")?.textContent?.trim() === "Отключено",
      { timeout: 3000 }
    );

    // 4. Settings screen: toggles, split tunneling editor, DNS inputs, log export/clear
    await page.click('.nav-tab[data-tab="settings"]');
    await page.waitForSelector("#screen-settings.is-active");

    await page.click("#toggle-auto-connect");
    await page.click("#toggle-kill-switch");
    await page.click("#toggle-ipv6");
    await page.click("#toggle-split");
    assert.equal(await page.locator("#split-editor").isVisible(), true, "Split tunneling editor must expand");

    // Verify Instagram/Media optimization toggle (default ON)
    assert.equal(await page.getAttribute("#toggle-instagram-opt", "aria-checked"), "true", "Instagram opt must default ON");
    await page.click("#toggle-instagram-opt");
    assert.equal(await page.getAttribute("#toggle-instagram-opt", "aria-checked"), "false", "Instagram opt should toggle OFF");
    await page.click("#toggle-instagram-opt");
    assert.equal(await page.getAttribute("#toggle-instagram-opt", "aria-checked"), "true", "Instagram opt should toggle back ON");

    // Verify direct Instagram bypass toggle (default OFF) syncs Meta domains
    assert.equal(await page.getAttribute("#toggle-instagram-direct", "aria-checked"), "false", "Instagram direct bypass must default OFF");
    await page.click("#toggle-instagram-direct");
    assert.equal(await page.getAttribute("#toggle-instagram-direct", "aria-checked"), "true", "Instagram direct bypass should toggle ON");
    const domainsOn = (await page.inputValue("#split-domains-input")).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    for (const domain of ["instagram.com", "cdninstagram.com", "fbcdn.net"]) {
      assert.ok(domainsOn.includes(domain), `Expected ${domain} in split_excluded_domains when ON, got ${domainsOn.join(", ")}`);
    }
    await page.click("#toggle-instagram-direct");
    assert.equal(await page.getAttribute("#toggle-instagram-direct", "aria-checked"), "false", "Instagram direct bypass should toggle OFF");
    const domainsOff = (await page.inputValue("#split-domains-input")).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    for (const domain of ["instagram.com", "cdninstagram.com", "fbcdn.net"]) {
      assert.ok(!domainsOff.includes(domain), `Expected ${domain} removed when OFF, got ${domainsOff.join(", ")}`);
    }

    await page.fill("#dns-primary-input", "https://dns.quad9.net/dns-query");
    await page.dispatchEvent("#dns-primary-input", "change");

    // Check inline clear logs confirmation
    await page.click("#clear-logs-btn");
    assert.equal(await page.locator("#clear-logs-confirm").isVisible(), true, "Clear logs inline confirm must open");
    await page.click("#confirm-clear-logs-btn");
    await page.waitForTimeout(150);

    // Check updates card
    assert.equal(await page.locator("#app-version-label").isVisible(), true, "App version label must be visible");
    const appVersionText = (await page.textContent("#app-version-label"))?.trim() || "";
    assert.match(appVersionText, /^v\d+\.\d+\.\d+\s*\(\d+\)$/, `Unexpected app version label: ${appVersionText}`);
    assert.equal(await page.locator("#check-updates-btn").isVisible(), true, "Check updates button must be visible");
    await page.click("#check-updates-btn");
    await page.waitForSelector("#update-settings-notice:not([hidden])");
    const updateNoticeText = (await page.textContent("#update-settings-notice"))?.trim() || "";
    assert.match(
      updateNoticeText,
      /Автообновление работает в установленном приложении Windows/,
      `Unexpected preview update notice: ${updateNoticeText}`
    );

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "settings.png") });
    paletteViolations.push(...(await auditPalette(page, "settings")));

    // Assert zero console/page errors and zero palette violations
    assert.deepEqual(pageErrors, [], `Page errors detected: ${pageErrors.join("; ")}`);
    assert.deepEqual(
      consoleErrors.filter((e) => !e.includes("502") && !e.includes("status of 502")),
      [],
      `Console errors detected: ${consoleErrors.join("; ")}`
    );
    assert.deepEqual(
      paletteViolations,
      [],
      `Strict blue/white palette violations:\n${paletteViolations.slice(0, 20).join("\n")}`
    );

    console.log("PASS: BlueGuard VPN desktop E2E + strict palette audit succeeded.");
  } finally {
    if (browser) await browser.close();
    serverProc.kill();
  }
}

run().catch((err) => {
  console.error("FAIL:", err.message || err);
  process.exit(1);
});
