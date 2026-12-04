// SPDX-License-Identifier: Apache-2.0
// Node test of the SDK WebAssembly module (docs/sdk-wasm.md): reference vectors byte for byte, decode of invalid
// encodings, keystore round trip and error codes, exact u64 limits, fees and expiry, the §6.2/§6.3 decision through
// `observe`, identity check, handle lifetime. Browser engines are tested by the consumers (YapWallet) with the same
// module.
//   node test_wasm.mjs <yap_sdk.mjs> <test-vectors dir>
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [modPath, vecDir] = process.argv.slice(2);
const create = (await import(pathToFileURL(modPath).href)).default;
const m = await create();
let fails = 0, checks = 0;
const check = (cond, msg) => { checks++; if (!cond) { fails++; console.log("FAIL " + msg); } };
const call = (method, args = {}) => JSON.parse(m.call(method, JSON.stringify(args)));
const okCall = (method, args = {}) => {
  const r = call(method, args);
  if (!r.ok) throw new Error(`${method}: ${r.code} ${r.error}`);
  return r;
};

const info = okCall("info");
check(info.wasm_api_version === 1 && info.sdk_api_version === 1, "api versions");
check(info.sodium_version === "1.0.22", `libsodium version ${info.sodium_version}`);
check(info.kdf.MODERATE.opslimit === "3" && info.kdf.MODERATE.memlimit === "268435456", "MODERATE parameters (ADR-0024)");

// Reference vectors (test-vectors/tx.json), signed from the vector seed: identical bytes and ids.
const tx = JSON.parse(readFileSync(`${vecDir}/tx.json`)).vectors;
let signedVectors = 0;
for (const v of tx.encode) {
  const b = v.body;
  if (b.payload.type !== "transfer" && b.payload.type !== "burn") continue;  // claims are not wallet operations
  const h = okCall("from_seed_for_tests", { seed_hex: v.seed }).handle;
  const common = { handle: h, chain_id: b.chain_id, nonce: b.nonce, fee: b.fee, expires_at_ms: b.expires_at_ms,
                   memo_hex: b.memo, amount_yip: b.payload.amount };
  const out = b.payload.type === "transfer"
    ? okCall("sign_transfer", { ...common, to: okCall("address_from_account_id", { account_id: b.payload.to }).address })
    : okCall("sign_burn", common);
  check(out.hex === v.tx_hex, `${v.name}: signed bytes equal the vector`);
  check(out.tx_id === v.tx_id, `${v.name}: tx_id`);
  check(out.nonce === b.nonce && out.fee === b.fee && out.expires_at_ms === b.expires_at_ms, `${v.name}: exact u64 strings`);
  const d = okCall("decode", { tx_hex: v.tx_hex });
  check(d.tx_id === v.tx_id && d.hex === v.tx_hex, `${v.name}: decode round trip`);
  check(okCall("destroy", { handle: h }).destroyed === true, `${v.name}: destroy`);
  signedVectors++;
}
check(signedVectors === 3, `three wallet vectors signed (${signedVectors})`);
for (const v of tx.decode_invalid) {
  const r = call("decode", { tx_hex: v.hex });
  check(!r.ok && r.code === "invalid_transaction", `decode_invalid ${v.name}: ${r.code}`);
}
check(call("address_parse", { address: "" }).code === "invalid_address", "empty address rejected");

// u64 at the boundary: canonical decimal strings only.
check(call("amount_format", { yip: "18446744073709551615" }).ok, "u64 max accepted");
for (const bad of ["18446744073709551616", "-1", "01", "1e3", "", " 1"]) {
  const r = call("amount_format", { yip: bad });
  check(!r.ok && r.code === "bad_argument", `non-canonical u64 '${bad}' rejected`);
}
check(call("amount_format", { yip: 1 }).code === "bad_argument", "a JS number is rejected");
check(okCall("amount_parse", { text: "1.5YAP" }).yip === "1500000", "amount grammar");
check(call("no_such_method").code === "bad_argument", "unknown method");

// Keystore: MODERATE by default; wrong password; tampered header; weak presets only under the test-only name.
const ks = okCall("create_keystore", { password: "correct horse" });
const ksDoc = JSON.parse(ks.keystore);
check(ksDoc.opslimit === "3" && ksDoc.memlimit === "268435456" && ksDoc.kdf === "argon2id", "default kdf is Argon2id MODERATE");
check(okCall("keystore_address", { keystore: ks.keystore }).address === ks.address, "public part readable");
const u = okCall("unlock", { keystore: ks.keystore, password: "correct horse" });
check(u.address === ks.address, "unlock gives the same address");
check(call("unlock", { keystore: ks.keystore, password: "wrong" }).code === "keystore_wrong_password", "wrong password code");
const tampered = { ...ksDoc, opslimit: "4" };
check(call("unlock", { keystore: JSON.stringify(tampered), password: "correct horse" }).ok === false, "tampered header rejected");
check(call("create_keystore", { password: "x", kdf: "INTERACTIVE" }).code === "bad_argument", "no weak preset by the usual name");
check(okCall("destroy", { handle: u.handle }).destroyed === true, "destroy");
check(call("address_of", { handle: u.handle }).code === "bad_argument", "a destroyed handle is unusable");

// Fees and expiry (contract §4, §5).
check(okCall("transfer_fee", { min_fee: "1000", account_creation_fee: "1000000", recipient_exists: false }).fee === "1001000",
      "fee with account creation");
check(call("transfer_fee", { min_fee: "200000", account_creation_fee: "0", recipient_exists: true }).code === "fee_above_limit",
      "untrusted min_fee above the local limit");
const exp = (w) => call("expiry_from_chain_time", { last_block_time_ms: "1000", window_s: w, heartbeat_s: "300",
                                                    max_tx_ttl_ms: "3600000" });
check(exp("360").expires_at_ms === "361000", "window from consensus time");
check(exp("359").code === "window_too_short", "window floor heartbeat + 60 s");
check(exp("2305843009213693952").code === "window_too_long", "window overflow refused");

// observe: the §6.2/§6.3 procedure on synthetic answers of one node.
const me = okCall("from_seed_for_tests", { seed_hex: "00".repeat(32) });
const signed = okCall("sign_transfer", { handle: me.handle, chain_id: "yapchain-testnet-2", to: me.address,
                                         amount_yip: "1", nonce: "5", fee: "1000", expires_at_ms: "1000000" });
const acctId = okCall("address_parse", { address: me.address }).account_id;
const ans = (height, obj) => ({ height: String(height), value: JSON.stringify(obj) });
const chainAns = (height, t, chain = "yapchain-testnet-2") => ans(height, { chain_id: chain, height: String(height),
  genesis_hash: "a".repeat(64), last_block_time_ms: String(t), total_supply: "1", total_minted: "1", total_burned: "0",
  query_api: "1" });
const txAns = (height, incs = []) => ans(height, { tx_id: signed.tx_id, executed: incs.some((c) => c === 0),
  inclusions: incs.map((c, i) => ({ height: String(i + 1), index: 0, code: c, code_name: c ? "ERR" : "OK" })) });
const accAns = (height, nonce) => ans(height, { address: me.address, account_id: acctId, exists: true, balance: "9",
                                                nonce: String(nonce) });
const exAns = (height, id) => ans(height, id ? { sender: me.address, nonce: "5", exists: true, tx_id: id, height: "3", index: 0 }
                                             : { sender: me.address, nonce: "5", exists: false });
const obs = (x) => okCall("observe", { tx_hex: signed.hex, ...x });
let o = obs({});
check(o.outcome === "unknown" && o.next_query.path === "/tx/" + signed.tx_id, "first query is /tx");
o = obs({ tx: txAns(10, [0]) });
check(o.outcome === "unknown" && o.next_query.path === "/chain", "no conclusion before the chain view");
check(obs({ tx: txAns(10, [0]), chain: chainAns(10, 5) }).outcome === "executed", "executed");
check(obs({ tx: txAns(10, [9]), chain: chainAns(10, 1000000) }).outcome === "pending", "failed inclusion + T == expires: pending");
o = obs({ tx: txAns(10), chain: chainAns(10, 1000001) });
check(o.outcome === "unknown" && o.next_query.path === "/account/" + me.address, "then the account");
check(obs({ tx: txAns(10), chain: chainAns(10, 1000001), account: accAns(9, 5) }).outcome === "unknown", "account below H");
o = obs({ tx: txAns(10), chain: chainAns(10, 1000001), account: accAns(10, 5) });
check(o.outcome === "not_executed" && o.next_query === null, "proven non-execution");
o = obs({ tx: txAns(10), chain: chainAns(10, 1000001), account: accAns(10, 6) });
check(o.next_query.path === `/executed/${me.address}/5`, "nonce used: ask /executed");
check(obs({ tx: txAns(10), chain: chainAns(10, 1000001), account: accAns(10, 6), executed: exAns(10, "c".repeat(64)) }).outcome
      === "superseded", "superseded");
check(obs({ tx: txAns(10), chain: chainAns(10, 1000001), account: accAns(10, 6), executed: exAns(10, null) }).outcome
      === "unknown", "inconsistent node");
check(obs({ tx: txAns(10), chain: chainAns(10, 1000001, "other-chain"), account: accAns(10, 0) }).outcome === "unknown",
      "another chain: nothing concluded");

// Identity: chain id and genesis hash both pinned.
const idArgs = { chain: chainAns(10, 1), comet_network: "yapchain-testnet-2", pinned_chain_id: "yapchain-testnet-2" };
check(okCall("check_identity", { ...idArgs, pinned_genesis_hash: "a".repeat(64) }).chain_id === "yapchain-testnet-2", "identity ok");
check(call("check_identity", { ...idArgs, pinned_genesis_hash: "b".repeat(64) }).code === "identity_mismatch", "genesis substitution");
check(call("check_identity", { ...idArgs, pinned_genesis_hash: "" }).code === "identity_mismatch", "empty pin fails closed");
check(okCall("destroy_all").destroyed >= 1, "destroy_all");

console.log(`${checks - fails}/${checks} wasm checks passed; randombytes=${info.randombytes} sodium=${info.sodium_version}`);
process.exit(fails ? 1 : 0);
