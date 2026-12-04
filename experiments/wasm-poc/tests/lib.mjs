import fs from 'node:fs';
import { chromium, firefox, webkit, devices } from 'playwright';
export const ORIGIN = process.env.ORIGIN ?? 'http://127.0.0.1:8080';
export const engines = { chromium, firefox, webkit };
export { devices };
// Sum of RSS (MiB) over every process of this container (all browser processes), sampled.
export function rssMiB() {
  let kb = 0;
  for (const p of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(p)) continue;
    try { const m = /VmRSS:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${p}/status`, 'utf8')); if (m) kb += +m[1]; } catch {}
  }
  return kb / 1024;
}
export function startRssSampler(ms = 50) {
  let peak = 0; const base = rssMiB();
  const t = setInterval(() => { peak = Math.max(peak, rssMiB()); }, ms);
  return { base, stop: () => { clearInterval(t); peak = Math.max(peak, rssMiB()); return { baseMiB: base, peakMiB: peak, deltaMiB: peak - base }; } };
}
export async function open(engine, opts = {}) {
  const browser = await engines[engine].launch();
  const ctx = await browser.newContext(opts);
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log(`[${engine}] pageerror`, e.message));
  return { browser, ctx, page };
}
