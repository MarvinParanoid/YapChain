// CSPRNG evidence: libsodium (wasm) randombytes implementation is "js" = crypto.getRandomValues; no fallback.
import { open, ORIGIN } from './lib.mjs';
let bad = 0;
for (const eng of ['chromium', 'firefox', 'webkit']) {
  // 1) count calls of the real crypto.getRandomValues while creating a keystore
  {
    const { browser, page } = await open(eng);
    await page.addInitScript(() => {
      window.__grv = { calls: 0, bytes: 0 };
      const orig = Crypto.prototype.getRandomValues;
      Crypto.prototype.getRandomValues = function (a) { window.__grv.calls++; window.__grv.bytes += a.byteLength; return orig.call(this, a); };
    });
    await page.goto(`${ORIGIN}/vectors.html`);
    const r = await page.evaluate(async () => {
      const { load } = await import('/yapwasm.js'); const Y = await load();
      const before = { ...window.__grv };
      const k1 = Y.createKeystore('throwaway', 'INTERACTIVE'); const k2 = Y.createKeystore('throwaway', 'INTERACTIVE');
      return { impl: Y.info().randombytes_implementation, before, after: { ...window.__grv }, distinct: k1.address !== k2.address };
    });
    const ok = r.impl === 'js' && r.after.calls > r.before.calls && r.distinct;
    console.log(`[${eng}] ${ok ? 'PASS' : 'FAIL'} randombytes_implementation_name()="${r.impl}"; crypto.getRandomValues calls during 2 key creations: ${r.after.calls - r.before.calls} (${r.after.bytes - r.before.bytes} bytes, 4 bytes per call); keys distinct=${r.distinct}`);
    if (!ok) bad++;
    await browser.close();
  }
  // 2) no fallback: make crypto.getRandomValues throw; the module must refuse instead of using another source
  {
    const { browser, page } = await open(eng);
    await page.addInitScript(() => { Crypto.prototype.getRandomValues = function () { throw new Error('CSPRNG disabled by test'); }; });
    await page.goto(`${ORIGIN}/vectors.html`);
    const r = await page.evaluate(async () => {
      try { const { load } = await import('/yapwasm.js'); const Y = await load(); Y.createKeystore('throwaway', 'INTERACTIVE'); return 'KEY CREATED WITHOUT CSPRNG'; }
      catch (e) { return 'refused: ' + String(e && e.message || e).slice(0, 120); }
    });
    const ok = r.startsWith('refused');
    console.log(`[${eng}] ${ok ? 'PASS' : 'FAIL'} with getRandomValues disabled: ${r}`);
    if (!ok) bad++;
    await browser.close();
  }
}
process.exit(bad ? 1 : 0);
