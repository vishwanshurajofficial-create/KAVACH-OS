// Interaction captures for the visual audit. Run from the audit tool directory:
//   node /path/to/interactions.mjs
// Requires the dev server on 127.0.0.1:5273.

import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';

const outDir = '/tmp/kavach-ui-audit/screens';
fs.mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ deviceScaleFactor: 1, viewport: { width: 1440, height: 900 } });
const go = async (route) => {
  await page.goto(`http://127.0.0.1:5273/#/${route}`, { waitUntil: 'networkidle' });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(350);
};
const shot = async (name) => {
  await page.screenshot({ path: path.join(outDir, `${name}.png`), animations: 'disabled' });
  console.log(name);
};

// Evidence: chain + claims tabs
await go('evidence');
await page.getByRole('button', { name: 'Chain', exact: true }).click();
await page.waitForTimeout(250);
await page.getByRole('button', { name: 'Verify' }).first().click();
await page.waitForTimeout(900);
await shot('evidence-chain-1440x900');

await page.getByRole('button', { name: 'Claims', exact: true }).click();
await page.waitForTimeout(250);
await shot('evidence-claims-1440x900');

// Activity drawer
await go('activity');
await page.locator('.tbl-row').first().click();
await page.waitForTimeout(300);
await shot('activity-drawer-1440x900');
await page.keyboard.press('Escape');

// Session drawer + verify
await go('sessions');
await page.locator('.tbl-row').first().click();
await page.waitForTimeout(250);
await page.getByRole('button', { name: 'Verify chain' }).click();
await page.waitForTimeout(900);
await shot('sessions-drawer-1440x900');
await page.keyboard.press('Escape');

// Launch modal
await page.getByRole('button', { name: 'Compose launch' }).click();
await page.waitForTimeout(200);
await page.getByRole('button', { name: 'Build command' }).click();
await page.waitForTimeout(600);
await shot('sessions-launch-1440x900');
await page.keyboard.press('Escape');

// Policies: evaluate a request (real handler)
await go('policies');
await page.getByRole('button', { name: 'Evaluate' }).click();
await page.waitForTimeout(800);
await shot('policies-evaluated-1440x900');

// Settings: consequential section
await go('settings');
await page.getByRole('button', { name: 'Consequential' }).click();
await page.waitForTimeout(250);
await shot('settings-consequential-1440x900');

// Daylight theme
await page.getByRole('button', { name: 'Appearance' }).click();
await page.getByRole('button', { name: 'Daylight' }).click();
await page.waitForTimeout(250);
await shot('settings-daylight-1440x900');
await page.getByRole('button', { name: 'Obsidian' }).click();

// Empty + error states: an instance with no evidence and no Core
await page.goto('http://127.0.0.1:5274/#/overview', { waitUntil: 'load' }).catch(() => {});
await browser.close();
