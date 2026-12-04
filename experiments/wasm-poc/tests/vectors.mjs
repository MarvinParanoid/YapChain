import { open, ORIGIN } from './lib.mjs';
let bad = 0;
for (const eng of (process.argv[2] ?? 'chromium,firefox,webkit').split(',')) {
  const { browser, page } = await open(eng);
  await page.goto(`${ORIGIN}/vectors.html`);
  await page.waitForFunction(() => window.__vectors, null, { timeout: 60000 });
  const v = await page.evaluate(() => window.__vectors);
  if (v.error) { console.log(`[${eng}] ERROR ${v.error}`); bad++; await browser.close(); continue; }
  const fails = v.results.filter((r) => !r.ok);
  console.log(`[${eng}] ${v.results.length - fails.length}/${v.results.length} vector checks passed; randombytes=${v.info.randombytes_implementation} sodium=${v.info.sodium_version}`);
  for (const f of fails) console.log(`[${eng}]   FAIL ${f.name} ${f.detail}`);
  bad += fails.length;
  await browser.close();
}
process.exit(bad ? 1 : 0);
