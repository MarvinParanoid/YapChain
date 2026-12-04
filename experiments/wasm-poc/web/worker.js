// Web Worker hosting its own wasm instance: Argon2id (unlock/create) and signing run off the UI thread.
// Messages are plain strings/numbers only (decimal strings for u64).
import { load } from '/yapwasm.js';
const ready = load('/dist/yap_wasm.js');
self.onmessage = async (ev) => {
  const { id, op, args } = ev.data;
  const t0 = performance.now();
  try {
    const Y = await ready;
    let r;
    if (op === 'timing') r = Y.timing;
    else r = Y[op](...args);
    self.postMessage({ id, ok: true, result: r, ms: performance.now() - t0, wasmMemoryBytes: Y.wasmMemoryBytes(),
      sodium: Y.info().randombytes_implementation });
  } catch (e) { self.postMessage({ id, ok: false, error: String(e.message || e), code: e.code }); }
};
