import { chromium } from "playwright";
import fs from "node:fs/promises";
import path from "node:path";

const baseURL = process.env.OPOSITE_PREVIEW_URL || "http://127.0.0.1:4173";
const outputDir = path.resolve("website-recording");
await fs.mkdir(outputDir, { recursive: true });

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({
  viewport: { width: 1440, height: 960 },
  deviceScaleFactor: 1,
  recordVideo: { dir: outputDir, size: { width: 1440, height: 960 } },
});
const page = await context.newPage();
page.setDefaultTimeout(10000);

try {
  await page.goto(baseURL, { waitUntil: "networkidle" });
  await page.screenshot({ path: path.join(outputDir, "website-homepage.png"), fullPage: true });
  await page.waitForTimeout(1800);
  await page.mouse.wheel(0, 650);
  await page.waitForTimeout(1400);
  await page.mouse.wheel(0, 700);
  await page.waitForTimeout(1200);
  for (const route of ["/download/", "/integrations/", "/legal/"]) {
    await page.goto(new URL(route, baseURL).toString(), { waitUntil: "networkidle" });
    await page.waitForTimeout(1700);
    await page.mouse.wheel(0, 520);
    await page.waitForTimeout(900);
  }
  await page.goto(baseURL, { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);
} finally {
  await context.close();
  await browser.close();
}

const videos = (await fs.readdir(outputDir)).filter((name) => name.endsWith(".webm"));
if (videos.length !== 1) throw new Error(`Expected one website recording, found ${videos.length}`);
await fs.rename(path.join(outputDir, videos[0]), path.join(outputDir, "OPOSITE-website-preview.webm"));
console.log("Website screen recording and homepage screenshot saved.");
