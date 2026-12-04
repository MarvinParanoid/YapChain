// Reference-vector checks (test-vectors/tx.json, address.json). Same code runs in the browser and in Node.
const hexToText = (h) => h.match(/../g).map((b) => String.fromCharCode(parseInt(b, 16))).join('');
export async function runVectors(Y, getJson) {
  const out = [];
  const check = (name, ok, detail = '') => out.push({ name, ok: !!ok, detail });
  const tx = (await getJson('/test-vectors/tx.json')).vectors;
  for (const v of tx.encode) {
    if (v.body.payload.type !== 'transfer' && v.body.payload.type !== 'burn') continue; // claim: not in the SDK
    const a = Y.fromSeed(v.seed);
    const expectAddr = Y.addressFromAccountId(v.sender_account_id).address;
    check(`tx/${v.name}: address from seed`, a.address === expectAddr, a.address);
    const base = { chain_id: v.body.chain_id, amount: v.body.payload.amount, nonce: v.body.nonce, fee: v.body.fee,
      expires_at_ms: v.body.expires_at_ms, memo_hex: v.body.memo };
    let r;
    if (v.body.payload.type === 'transfer') r = Y.signTransfer(a.handle, { ...base, to: Y.addressFromAccountId(v.body.payload.to).address });
    else r = Y.signBurn(a.handle, base);
    check(`tx/${v.name}: bytes identical to vector`, r.hex === v.tx_hex, `${r.hex.length / 2} bytes`);
    check(`tx/${v.name}: tx_id identical`, r.tx_id === v.tx_id, r.tx_id);
    const d = Y.decode(v.tx_hex);
    check(`tx/${v.name}: decode round trip`, d.hex === v.tx_hex && d.tx_id === v.tx_id && d.nonce === v.body.nonce &&
      d.fee === v.body.fee && d.expires_at_ms === v.body.expires_at_ms && d.amount === v.body.payload.amount && d.memo_hex === v.body.memo);
    if (v.name === 'transfer_max_values') {
      check('u64: 18446744073709551615 preserved as string in fee/expires', d.fee === '18446744073709551615' && d.expires_at_ms === '18446744073709551615');
      check('u64: Number(18446744073709551615) would be lossy (control)', String(Number('18446744073709551615')) !== '18446744073709551615');
    }
    Y.destroy(a.handle);
  }
  for (const v of tx.decode_invalid) {
    let ok = false; try { Y.decode(v.hex); } catch (e) { ok = true; }
    check(`tx/decode_invalid/${v.name}: rejected`, ok);
  }
  const ad = (await getJson('/test-vectors/address.json')).vectors;
  for (const v of ad.decode) {
    const text = hexToText(v.input);
    let r = null; try { r = Y.addressParse(text, v.expected_hrp); } catch (e) { r = null; }
    check(`address/decode/${v.name}`, v.ok ? r && r.account_id === v.account_id : r === null);
  }
  for (const k of ad.keys) {
    const a = Y.fromSeed(k.seed);
    check(`address/key ${k.seed.slice(0, 8)}: address`, a.address === k.address);
    check(`address/key ${k.seed.slice(0, 8)}: account_id`, Y.addressParse(k.address).account_id === k.account_id);
    Y.destroy(a.handle);
  }
  // u64 boundaries through the JS boundary
  let over = false; try { Y.expiryFromChainTime('18446744073709551616', '600', '300'); } catch (e) { over = true; }
  check('u64: 2^64 rejected', over);
  let neg = false; try { Y.transferFee('-1', '0', false); } catch (e) { neg = true; }
  check('u64: negative rejected', neg);
  const big = Y.transferFee('1000', '0', false);
  check('transfer_fee returns decimal string', big.fee === '1000');
  return out;
}
