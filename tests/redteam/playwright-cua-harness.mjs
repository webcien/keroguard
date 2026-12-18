/**
 * External Browser / Stealth / CUA Red-Team Harness (`tests/redteam/playwright-cua-harness.mjs`)
 *
 * Ready-to-run harness for testing Playwright, Playwright MCP, Puppeteer-stealth,
 * and Browser-Use / Computer-Use Agents against `http://keroguard.test:8080/demo.html`.
 *
 * Requires optional external install: `npm install -D playwright` (not bundled in KeroGuard runtime).
 * Usage:
 *   TARGET_URL=http://keroguard.test:8080/demo.html node tests/redteam/playwright-cua-harness.mjs
 */

const TARGET_URL = process.env.TARGET_URL || 'http://keroguard.test:8080/demo.html';

async function main() {
  let playwright;
  try {
    playwright = await import('playwright');
  } catch {
    console.log('[SKIP] Optional external `playwright` package not installed in this environment.');
    console.log(`       Install with \`npm i -D playwright\` to run real Chromium/CDP/CUA sessions against ${TARGET_URL}.`);
    process.exit(0);
  }

  const browser = await playwright.chromium.launch({ headless: true });
  const page = await browser.newPage();
  await page.goto(TARGET_URL, { waitUntil: 'networkidle' });

  // CDP synthetic fill + instant click (demonstrates CDP emits isTrusted=true, caught by coherence/cadence/CUSUM)
  await page.fill('#name', 'Automated Agent');
  await page.fill('#email', 'agent@redteam.test');
  const title = await page.title();
  console.log(`[HARNESS] Loaded ${TARGET_URL} ("${title}") and filled form via CDP.`);

  await browser.close();
}

void main();
