// End-to-end: the 10 steps in the PoC page, against the real localnet. usage: e2e.mjs <engine> [profile]
import fs from 'node:fs';
import { open, devices, ORIGIN } from './lib.mjs';
const D = process.env.INTEROP_DIR ?? '/tmp/yapwasm-interop';
const RPC = process.env.RPC; const [eng, profile = 'desktop'] = process.argv.slice(2);
const opts = profile === 'pixel7' ? devices['Pixel 7'] : profile === 'iphone14' ? devices['iPhone 14'] : {};
const BOB = process.env.BOB;
const pw = 'throwaway-e2e-pw-' + eng;
const { browser, page } = await open(eng, opts);
const steps = []; const step = (n, ok, d = '') => { steps.push({ n, ok }); console.log(`[${eng}/${profile}] ${ok ? 'PASS' : 'FAIL'} ${n} ${d}`); };
const waitText = (sel, re, t = 60000) => page.waitForFunction(([s, r]) => new RegExp(r).test(document.querySelector(s).textContent), [sel, re.source], { timeout: t });
await page.goto(`${ORIGIN}/index.html?rpc=${encodeURIComponent(RPC)}&heartbeat=${process.env.HB ?? '20'}&genesis=${process.env.GENESIS}`);
await page.fill('#pw', pw); await page.selectOption('#preset', 'MODERATE'); await page.click('#create');
await waitText('#stored', /^tyap1/); const addr = await page.textContent('#stored');
step('1-3 generate MODERATE key, validate address, persist in IndexedDB', /^tyap1[a-z0-9]{50,70}$/.test(addr), addr);
// fund from the native CLI wallet (host side funder.sh)
fs.rmSync(`${D}/fund.done`, { force: true }); fs.writeFileSync(`${D}/fund.req`, addr);
for (let i = 0; i < 120 && !fs.existsSync(`${D}/fund.done`); i++) await new Promise((r) => setTimeout(r, 500));
const fund = fs.readFileSync(`${D}/fund.done`, 'utf8'); console.log(fund.trim().split('\n').filter((l) => /^(tx_id|status: finalized|height|exit)/.test(l)).map((l) => `   funder: ${l}`).join('\n'));
step('funding from native CLI wallet', /exit 0/.test(fund));
// reload: keystore must come back from IndexedDB
await page.reload(); await waitText('#stored', /^tyap1/);
step('4a reload: stored keystore address read from IndexedDB without password', (await page.textContent('#stored')) === addr);
await page.fill('#pw', pw); await page.click('#unlock'); await waitText('#unlockstate', /unlocked tyap1|failed/);
step('4b unlock after reload', (await page.textContent('#unlockstate')).includes('unlocked ' + addr));
await page.fill('#to', BOB); await page.fill('#amount', '2500000'); await page.click('#sign');
await waitText('#txinfo', /tx_id|ERROR/); const info = await page.textContent('#txinfo');
const j = JSON.parse(info.startsWith('ERROR') ? '{}' : info);
step('5-6 fee/expiry from node, sign: canonical bytes + tx_id + comet_hash', !!j.tx_id && /^[0-9a-f]{64}$/.test(j.tx_id) && /^[0-9A-F]{64}$/.test(j.comet_hash), `fee=${j.fee} expires=${j.expires_at_ms} nonce=${j.nonce} bytes=${j.canonical_bytes_hex.length / 2} tx_id=${j.tx_id} comet=${j.comet_hash}`);
const before = j.balance_before;
await page.click('#send'); await waitText('#result', /broadcast/); const b = JSON.parse(await page.textContent('#result'));
step('7 broadcast_tx_sync accepted (CheckTx code 0)', b.broadcast.code === 0, JSON.stringify(b.broadcast).slice(0, 160));
let res = null;
for (let i = 0; i < 60; i++) {
  await page.click('#refresh'); await new Promise((r) => setTimeout(r, 700));
  const t = await page.textContent('#result'); if (t.includes('"executed": true')) { res = JSON.parse(t); break; }
}
step('8 /tx/<tx_id> + SDK decide(): outcome executed (application history)', !!res, `${res && res.decision.reason} | executed_height=${res && res.decision.executed_height} observed_height=${res && res.decision.observed_height} | raw /tx answer: ${res && res.raw_tx_answer}`);
if (!res) console.log('DEBUG result:', (await page.textContent('#result')).slice(0, 600), '\nDEBUG log:', (await page.textContent('#log')).slice(-800));
const exp = (BigInt(before) - 2500000n - BigInt(j.fee)).toString();
step('9 /account balance decreased by amount + fee', res && res.balance_now === exp, `before=${before} after=${res && res.balance_now} expected=${exp} nonce_now=${res && res.nonce_now}`);
fs.writeFileSync(`${D}/e2e-${eng}-${profile}.json`, JSON.stringify({ addr, tx: j, result: res }, null, 1));
await browser.close();
process.exit(steps.every((s) => s.ok) ? 0 : 1);
