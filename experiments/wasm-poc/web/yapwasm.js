// JS wrapper: loads the wasm module and JSON-parses its string results. No crypto, no encoding here.
export class YapError extends Error {
  constructor(r) { super(r.error); this.code = r.code; }
}
export async function load(url = '/dist/yap_wasm.js') {
  const t0 = performance.now();
  const create = (await import(/* @vite-ignore */ url)).default;
  const t1 = performance.now();
  const M = await create();
  const t2 = performance.now();
  const call = (name, ...args) => {
    const r = JSON.parse(M[name](...args));
    if (!r.ok) throw new YapError(r);
    return r;
  };
  const HRP = 'tyap';
  return {
    timing: { import_ms: t1 - t0, instantiate_ms: t2 - t1 },
    wasmMemoryBytes: () => M.wasmMemory.buffer.byteLength,
    info: () => call('info'),
    createKeystore: (pw, preset = 'MODERATE') => call('create_keystore', pw, preset, HRP),
    keystoreAddress: (ks) => call('keystore_address', ks, HRP),
    unlock: (ks, pw) => call('unlock', ks, pw, HRP),
    fromSeed: (seedHex) => call('from_seed', seedHex, HRP),
    addressOf: (h) => call('address_of', h, HRP),
    destroy: (h) => call('destroy', h),
    addressParse: (t, hrp = HRP) => call('address_parse', t, hrp),
    addressFromAccountId: (hex, hrp = HRP) => call('address_from_account_id', hex, hrp),
    amountParse: (t) => call('amount_parse', t),
    transferFee: (minFee, creationFee, exists, maxFee = '100000', maxCreation = '1000000') =>
      call('transfer_fee', minFee, creationFee, exists, maxFee, maxCreation),
    expiryFromChainTime: (lastMs, windowS, heartbeatS, maxTtlMs = '3600000') =>
      call('expiry_from_chain_time', lastMs, windowS, heartbeatS, maxTtlMs),
    signTransfer: (h, o) => call('sign_transfer', h, o.chain_id, o.to, o.amount, o.nonce, o.fee, o.expires_at_ms, o.memo_hex ?? '', HRP),
    signBurn: (h, o) => call('sign_burn', h, o.chain_id, o.amount, o.nonce, o.fee, o.expires_at_ms, o.memo_hex ?? '', HRP),
    decode: (hex) => call('decode', hex, HRP),
    parseChain: (height, body) => call('parse_chain', height, body),
    parseParams: (height, body) => call('parse_params', height, body),
    parseAccount: (height, body, addr) => call('parse_account', height, body, addr, HRP),
    checkIdentity: (pinChain, pinGenesis, cometNetwork, height, body) => call('check_identity', pinChain, pinGenesis, cometNetwork, height, body),
    observe: (txHex, obsJson) => call('observe', txHex, obsJson, HRP),
  };
}
