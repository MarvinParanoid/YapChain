// Measurements per engine/profile. usage: measure.mjs <engine> <profile: desktop|pixel7|iphone14> [presets]
import fs from 'node:fs';
import zlib from 'node:zlib';
import { open, devices, ORIGIN, startRssSampler } from './lib.mjs';
const [eng, profile = 'desktop', presetArg = 'INTERACTIVE,MODERATE,SENSITIVE'] = process.argv.slice(2);
const ctxOpts = profile === 'pixel7' ? devices['Pixel 7'] : profile === 'iphone14' ? devices['iPhone 14'] : {};
const out = { engine: eng, profile, emulated: profile !== 'desktop' };

// ---- sizes (host side, from the files the server delivers)
const sizes = {};
for (const f of ['yap_wasm.wasm', 'yap_wasm.js']) {
  const buf = Buffer.from(await (await fetch(`${ORIGIN}/dist/${f}`)).arrayBuffer());
  sizes[f] = { raw: buf.length, gzip9: zlib.gzipSync(buf, { level: 9 }).length,
    brotli11: zlib.brotliCompressSync(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }).length };
}
out.sizes = sizes;

const sample = async ({ preset, where }) => {
  const r = { preset, where };
  const pw = 'throwaway-measure-pw';
  // ticker: longest gap between 10 ms timer callbacks while the work runs
  let last = performance.now(), maxGap = 0; const tick = setInterval(() => { const n = performance.now(); maxGap = Math.max(maxGap, n - last); last = n; }, 10);
  let call, closeFn;
  if (where === 'worker') {
    const w = new Worker('/worker.js', { type: 'module' }); let id = 0; const pending = new Map();
    w.onmessage = (e) => { pending.get(e.data.id)(e.data); pending.delete(e.data.id); };
    call = (op, ...args) => new Promise((res, rej) => { const i = ++id; pending.set(i, (d) => d.ok ? res(d) : rej(new Error(d.error))); w.postMessage({ id: i, op, args }); });
    const t0 = performance.now(); await call('info'); r.worker_ready_ms = performance.now() - t0;
    closeFn = () => w.terminate();
  } else {
    const { load } = await import('/yapwasm.js'); const Y = await load(); r.init = Y.timing;
    call = async (op, ...args) => { const t = performance.now(); const result = Y[op](...args); return { result, ms: performance.now() - t, wasmMemoryBytes: Y.wasmMemoryBytes() }; };
    closeFn = () => {};
  }
  try {
    maxGap = 0; last = performance.now();
    const c = await call('createKeystore', pw, preset);
    await new Promise((x) => setTimeout(x, 50)); r.create_ms = c.ms; r.mem_after_create = c.wasmMemoryBytes; r.create_maxgap_ms = maxGap;
    maxGap = 0; last = performance.now();
    const t0 = performance.now();
    const u = await call('unlock', c.result.keystore, pw);
    r.unlock_wall_ms = performance.now() - t0; await new Promise((x) => setTimeout(x, 50)); r.unlock_call_ms = u.ms; r.mem_after_unlock = u.wasmMemoryBytes; r.unlock_maxgap_ms = maxGap;
    r.address_ok = u.result.address === c.result.address;
    const h = u.result.handle;
    const spec = { chain_id: 'yapchain-localnet-1', to: c.result.address, amount: '1500000', nonce: '1', fee: '1000', expires_at_ms: '1796366999999', memo_hex: '' };
    const N = 50; const ts = performance.now();
    for (let i = 0; i < N; i++) await call('signTransfer', h, { ...spec, nonce: String(i) });
    r.sign_avg_ms = (performance.now() - ts) / N;
    await call('destroy', h);
  } catch (e) { r.error = String(e && e.message || e); }
  clearInterval(tick); closeFn();
  r.mem_mib_after = undefined;
  return r;
};
out.cases = []; console.log('sizes', JSON.stringify(sizes));
// init timing: 3 fresh pages (cold per page; HTTP cache disabled by the server)
{
  const t = [];
  for (let i = 0; i < 3; i++) {
    const { browser, page } = await open(eng, ctxOpts);
    await page.goto(`${ORIGIN}/vectors.html`);
    t.push(await page.evaluate(async () => { const { load } = await import('/yapwasm.js'); const Y = await load(); return { ...Y.timing, mem: Y.wasmMemoryBytes(), rnd: Y.info().randombytes_implementation }; }));
    await browser.close();
  }
  out.init = t; console.log('init', JSON.stringify(t));
}
for (const preset of presetArg.split(',')) for (const where of ['main', 'worker']) {
  if (where === 'worker' && preset === 'SENSITIVE') continue; // main-thread SENSITIVE already shows the memory behaviour
  const { browser, page } = await open(eng, ctxOpts);
  await page.goto(`${ORIGIN}/vectors.html`);
  const s = startRssSampler(25);
  let res;
  try { res = await Promise.race([page.evaluate(sample, { preset, where }).catch((e) => ({ preset, where, error: 'evaluate: ' + e.message.split('\n')[0] })),
    new Promise((r) => setTimeout(() => r({ preset, where, error: 'timeout 240 s' }), 240000))]); } catch (e) { res = { preset, where, error: String(e) }; }
  res.rss = s.stop();
  out.cases.push(res);
  console.log(`[${eng}/${profile}] ${preset}/${where}:`, JSON.stringify(res));
  await Promise.race([browser.close().catch(() => {}), new Promise((r) => setTimeout(r, 15000))]);
}
fs.mkdirSync('results', { recursive: true });
fs.writeFileSync(`results/measure-${eng}-${profile}.json`, JSON.stringify(out, null, 1));
process.exit(0);
