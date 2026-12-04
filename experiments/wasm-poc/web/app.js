// UI + IndexedDB + fetch only. All keys, hashing, Argon2id, encoding and signing happen in the wasm module (worker).
const $ = (id) => document.getElementById(id);
const log = (m) => { $('log').textContent += `${new Date().toISOString().slice(11, 23)} ${m}\n`; };
const qs = new URLSearchParams(location.search);
if (qs.get('rpc')) $('rpc').value = qs.get('rpc');
if (qs.get('genesis')) $('genesis').value = qs.get('genesis');
if (qs.get('heartbeat')) $('heartbeat').value = qs.get('heartbeat');

// ---- wallet worker client
const worker = new Worker('/worker.js', { type: 'module' });
let wid = 0; const pending = new Map();
worker.onmessage = (e) => { pending.get(e.data.id)(e.data); pending.delete(e.data.id); };
const W = (op, ...args) => new Promise((res, rej) => { const id = ++wid; pending.set(id, (d) => (d.ok ? res(d) : rej(Object.assign(new Error(d.error), { code: d.code })))); worker.postMessage({ id, op, args }); });

// ---- IndexedDB (stores only the encrypted keystore document)
const idb = () => new Promise((res, rej) => { const r = indexedDB.open('yapwallet-poc', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
const kv = async (mode, fn) => { const db = await idb(); return new Promise((res, rej) => { const t = db.transaction('kv', mode); const out = fn(t.objectStore('kv')); t.oncomplete = () => res(out.result); t.onerror = () => rej(t.error); }); };
const putKs = (v) => kv('readwrite', (s) => s.put(v, 'keystore'));
const getKs = () => kv('readonly', (s) => s.get('keystore'));
const delKs = () => kv('readwrite', (s) => s.delete('keystore'));

// ---- RPC (CometBFT abci_query, application JSON in base64)
const rpc = () => $('rpc').value.replace(/\/$/, '');
async function query(path) {
  const r = await (await fetch(`${rpc()}/abci_query?path=${encodeURIComponent(`"${path}"`)}`)).json();
  const resp = r.result.response;
  if (resp.code !== 0) throw new Error(`query ${path}: code ${resp.code} ${resp.log}`);
  // raw answer text + response height; interpretation (strict parsing, u64) is done by the C++ in wasm
  const bytes = Uint8Array.from(atob(resp.value), (c) => c.charCodeAt(0));
  return { height: String(resp.height), body: new TextDecoder().decode(bytes) };
}
const Wr = async (op, ...a) => (await W(op, ...a)).result;
let handle = null, myAddr = null, signed = null, balanceBefore = null;
const show = (id, v) => { $(id).textContent = typeof v === 'string' ? v : JSON.stringify(v, null, 1); };

async function refreshStored() {
  const ks = await getKs();
  if (!ks) { $('stored').textContent = '-'; return; }
  const a = JSON.parse((await W('keystoreAddress', ks)).result.address ? JSON.stringify((await W('keystoreAddress', ks)).result) : '{}');
  myAddr = a.address; $('stored').textContent = a.address;
  $('addrcheck').textContent = 'valid Bech32m (checked by yap::crypto in wasm)'; $('addrcheck').className = 'ok';
}
$('create').onclick = async () => {
  try {
    const t = performance.now();
    const r = await W('createKeystore', $('pw').value, $('preset').value);
    log(`keystore created (${$('preset').value}) in ${Math.round(performance.now() - t)} ms`);
    const v = await W('addressParse', r.result.address);
    $('addrcheck').textContent = `valid; account_id ${v.result.account_id}`; $('addrcheck').className = 'ok';
    await putKs(r.result.keystore); log('keystore persisted in IndexedDB'); await refreshStored();
  } catch (e) { log('create failed: ' + e.message); }
};
$('wipe').onclick = async () => { await delKs(); handle = null; $('unlockstate').textContent = 'locked'; await refreshStored(); log('deleted'); };
$('reload').onclick = () => location.reload();
$('unlock').onclick = async () => {
  try {
    const ks = await getKs(); const t = performance.now();
    if (handle != null) await W('destroy', handle);
    const r = await W('unlock', ks, $('pw').value); handle = r.result.handle; myAddr = r.result.address;
    $('unlockstate').textContent = `unlocked ${r.result.address}`; $('unlockstate').className = 'ok';
    log(`unlocked in ${Math.round(performance.now() - t)} ms (worker; UI thread stayed responsive)`);
  } catch (e) { $('unlockstate').textContent = 'unlock failed: ' + e.message; $('unlockstate').className = 'bad'; log('unlock failed: ' + e.message); }
};
$('sign').onclick = async () => {
  try {
    if (handle == null) throw new Error('unlock first');
    const q = { params: await query('/params'), chain: await query('/chain') };
    const params = await Wr('parseParams', q.params.height, q.params.body);
    const chain = await Wr('parseChain', q.chain.height, q.chain.body);
    const net = (await (await fetch(`${rpc()}/status`)).json()).result.node_info.network;
    await Wr('checkIdentity', $('chain').value, $('genesis').value, net, q.chain.height, q.chain.body); // throws on mismatch
    const to = $('to').value.trim();
    const me = await Wr('parseAccount', ...Object.values(await query(`/account/${myAddr}`)), myAddr);
    const dest = await Wr('parseAccount', ...Object.values(await query(`/account/${to}`)), to);
    balanceBefore = me.balance;
    const fee = (await W('transferFee', params.min_fee, params.account_creation_fee, dest.exists)).result.fee;
    const hb = $('heartbeat').value; const window_s = String(Number(hb) + 120);
    const exp = (await W('expiryFromChainTime', chain.last_block_time_ms, window_s, hb, params.max_tx_ttl_ms)).result.expires_at_ms;
    const spec = { chain_id: chain.chain_id, to, amount: $('amount').value, nonce: me.nonce, fee, expires_at_ms: exp, memo_hex: $('memo').value };
    const t = performance.now(); signed = (await W('signTransfer', handle, spec)).result;
    const dec = (await W('decode', signed.hex)).result;
    show('txinfo', { fee, expires_at_ms: exp, nonce: me.nonce, recipient_exists: dest.exists, balance_before: balanceBefore, sign_ms: Math.round(performance.now() - t),
      canonical_bytes_hex: signed.hex, tx_id: signed.tx_id, comet_hash: signed.comet_hash, decoded: dec });
    log('signed; tx_id ' + signed.tx_id);
  } catch (e) { log('sign failed: ' + e.message); show('txinfo', 'ERROR ' + e.message); }
};
$('send').onclick = async () => {
  try {
    if (!signed) throw new Error('sign first');
    const r = await (await fetch(`${rpc()}/broadcast_tx_sync?tx=0x${signed.hex}`)).json();
    show('result', { broadcast: r.result ?? r.error, note: 'CheckTx accepted is not execution; click Check' }); log('broadcast_tx_sync: code ' + (r.result && r.result.code));
  } catch (e) { log('broadcast failed: ' + e.message); }
};
$('refresh').onclick = async () => {
  try {
    // follow the SDK's own next_query until it is settled (decision rules of contract 6.2/6.3 live in C++)
    const obs = {}; let d = null;
    for (let i = 0; i < 5; i++) {
      d = await Wr('observe', signed.hex, JSON.stringify(obs));
      if (!d.next_query) break;
      const path = { tx: `/tx/${signed.tx_id}`, chain: '/chain', account: `/account/${myAddr}`, executed: `/executed/${myAddr}/${signed.nonce}` }[d.next_query];
      const r = await query(path); obs[d.next_query] = { height: r.height, json: r.body };
    }
    const a = obs.account ? await Wr('parseAccount', obs.account.height, obs.account.json, myAddr) : await Wr('parseAccount', ...Object.values(await query(`/account/${myAddr}`)), myAddr);
    show('result', { outcome: d.outcome, reason: d.reason, executed: d.outcome === 'executed', decision: d, raw_tx_answer: obs.tx && obs.tx.json,
      balance_before: balanceBefore, balance_now: a.balance, nonce_now: a.nonce });
  } catch (e) { log('refresh failed: ' + e.message); }
};
refreshStored().catch((e) => log('init: ' + e.message));
window.__poc = { query, ready: true };
