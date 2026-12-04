// SPDX-License-Identifier: Apache-2.0
// Node test of the SDK WebAssembly module (docs/sdk-wasm.md). With the test build: reference vectors byte for byte,
// decode of invalid encodings, keystore round trip and error codes, exact u64 limits, the session pin and the limits
// enforced at signing, the §6.2/§6.3 decision through `observe` with its identity check, handle lifetime. With the
// release build: the test-only API is absent. Browser engines are tested by the consumers (YapWallet) with the same
// module.
//   node test_wasm.mjs <test yap_sdk.mjs> <release yap_sdk.mjs> <test-vectors dir>
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [testModPath, releaseModPath, vecDir] = process.argv.slice(2);
const load = async (p) => (await import(pathToFileURL(p).href)).default();
let fails = 0, checks = 0;
const check = (cond, msg) => { checks++; if (!cond) { fails++; console.log("FAIL " + msg); } };

// ---------------------------------------------------------------- release module: no test API
{
  const r = await load(releaseModPath);
  const call = (method, args = {}) => JSON.parse(r.call(method, JSON.stringify(args)));
  check(call("info").test_api === false, "release: test_api is false");
  check(call("from_seed_for_tests", { seed_hex: "00".repeat(32) }).code === "bad_argument", "release: no from_seed_for_tests");
  check(call("sign_vector_for_tests", {}).code === "bad_argument", "release: no sign_vector_for_tests");
  check(call("create_keystore", { password: "x", kdf: "INTERACTIVE_TEST_ONLY" }).code === "bad_argument",
        "release: no INTERACTIVE_TEST_ONLY preset");
}

const m = await load(testModPath);
const call = (method, args = {}) => JSON.parse(m.call(method, JSON.stringify(args)));
const okCall = (method, args = {}) => {
  const r = call(method, args);
  if (!r.ok) throw new Error(`${method}: ${r.code} ${r.error}`);
  return r;
};

const info = okCall("info");
check(info.wasm_api_version === 1 && info.sdk_api_version === 1 && info.test_api === true, "api versions, test build");
check(info.sodium_version === "1.0.22", `libsodium version ${info.sodium_version}`);
check(info.randombytes === "js", `random source ${info.randombytes}`);
check(info.kdf.MODERATE.opslimit === "3" && info.kdf.MODERATE.memlimit === "268435456", "MODERATE parameters (ADR-0024)");

// Before configure_network: signing, identity, fee and expiry helpers are refused.
check(call("sign_burn", { handle: 1 }).code === "not_configured", "signing needs the session pin");
check(call("transfer_fee", { min_fee: "1", account_creation_fee: "1", recipient_exists: true }).code === "not_configured",
      "fee helper needs the configured limits");
for (const bad of [{ chain_id: "", genesis_hash: "a".repeat(64), heartbeat_s: "300" },
                   { chain_id: "x", genesis_hash: "A".repeat(64), heartbeat_s: "300" },
                   { chain_id: "x", genesis_hash: "a".repeat(64), heartbeat_s: "300", hrp: "TYAP" },
                   { chain_id: "x", genesis_hash: "a".repeat(64), heartbeat_s: 300 }]) {
  check(call("configure_network", bad).code === "bad_argument", `bad configuration rejected ${JSON.stringify(bad)}`);
}

// Reference vectors (test-vectors/tx.json) through the test-only exact signer: identical bytes and ids.
const tx = JSON.parse(readFileSync(`${vecDir}/tx.json`)).vectors;
let signedVectors = 0;
for (const v of tx.encode) {
  const b = v.body;
  if (b.payload.type !== "transfer" && b.payload.type !== "burn") continue;  // claims are not wallet operations
  const h = okCall("from_seed_for_tests", { seed_hex: v.seed }).handle;
  const spec = { handle: h, chain_id: b.chain_id, nonce: b.nonce, fee: b.fee, expires_at_ms: b.expires_at_ms,
                 memo_hex: b.memo, amount_yip: b.payload.amount };
  if (b.payload.type === "transfer") spec.to = okCall("address_from_account_id", { account_id: b.payload.to }).address;
  const out = okCall("sign_vector_for_tests", spec);
  check(out.hex === v.tx_hex, `${v.name}: signed bytes equal the vector`);
  check(out.tx_id === v.tx_id, `${v.name}: tx_id`);
  check(out.nonce === b.nonce && out.fee === b.fee && out.expires_at_ms === b.expires_at_ms, `${v.name}: exact u64 strings`);
  const d = okCall("decode", { tx_hex: v.tx_hex });
  check(d.tx_id === v.tx_id && d.hex === v.tx_hex, `${v.name}: decode round trip`);
  check(okCall("destroy", { handle: h }).destroyed === true, `${v.name}: destroy`);
  signedVectors++;
}
check(signedVectors === 3, `three wallet vectors signed byte for byte (${signedVectors})`);
for (const v of tx.decode_invalid) {
  const r = call("decode", { tx_hex: v.hex });
  check(!r.ok && r.code === "invalid_transaction", `decode_invalid ${v.name}: ${r.code}`);
}
check(call("address_parse", { address: "" }).code === "invalid_address", "empty address rejected");

// u64 at the boundary: canonical decimal strings only.
const MAX = "18446744073709551615";
check(call("amount_format", { yip: MAX }).ok, "u64 max accepted");
for (const bad of ["18446744073709551616", "-1", "01", "1e3", "", " 1"]) {
  const r = call("amount_format", { yip: bad });
  check(!r.ok && r.code === "bad_argument", `non-canonical u64 '${bad}' rejected`);
}
check(call("amount_format", { yip: 1 }).code === "bad_argument", "a JS number is rejected");
check(okCall("amount_parse", { text: "1.5YAP" }).yip === "1500000", "amount grammar");
check(call("no_such_method").code === "bad_argument", "unknown method");
check(JSON.parse(m.call("\ud800", "{}")).code === "bad_argument", "an invalid method name is reported, not thrown");

// The session pin of a production-like network: heartbeat 300 s, default limits.
const CHAIN = "yapchain-testnet-2", GENESIS = "a".repeat(64);
okCall("configure_network", { chain_id: CHAIN, genesis_hash: GENESIS, heartbeat_s: "300" });

// Keystore: MODERATE by default; wrong password; tampered header.
const ks = okCall("create_keystore", { password: "correct horse" });
const ksDoc = JSON.parse(ks.keystore);
check(ksDoc.opslimit === "3" && ksDoc.memlimit === "268435456" && ksDoc.kdf === "argon2id", "default kdf is Argon2id MODERATE");
check(okCall("keystore_address", { keystore: ks.keystore }).address === ks.address, "public part readable");
const u = okCall("unlock", { keystore: ks.keystore, password: "correct horse" });
check(u.address === ks.address, "unlock gives the same address");
check(call("unlock", { keystore: ks.keystore, password: "wrong" }).code === "keystore_wrong_password", "wrong password code");
check(call("unlock", { keystore: JSON.stringify({ ...ksDoc, opslimit: "4" }), password: "correct horse" }).ok === false,
      "tampered header rejected");
check(okCall("destroy", { handle: u.handle }).destroyed === true, "destroy");
check(call("address_of", { handle: u.handle }).code === "bad_argument", "a destroyed handle is unusable");
check(call("address_of", { handle: 4294967296 + u.handle }).code === "bad_argument", "out-of-range handle rejected (no aliasing)");

// Fees and expiry (contract §4, §5) with the configured limits and heartbeat.
check(okCall("transfer_fee", { min_fee: "1000", account_creation_fee: "1000000", recipient_exists: false }).fee === "1001000",
      "fee with account creation");
check(call("transfer_fee", { min_fee: "200000", account_creation_fee: "0", recipient_exists: true }).code === "fee_above_limit",
      "untrusted min_fee above the local limit");
const exp = (w) => call("expiry_from_chain_time", { last_block_time_ms: "1000", window_s: w, max_tx_ttl_ms: "3600000" });
check(exp("360").expires_at_ms === "361000", "window from consensus time");
check(exp("359").code === "window_too_short", "window floor heartbeat + 60 s");
check(exp("2305843009213693952").code === "window_too_long", "window overflow refused");

// Limits enforced by sign_* itself (review M-A).
const me = okCall("from_seed_for_tests", { seed_hex: "00".repeat(32) });
const T = 1000000;
const base = { handle: me.handle, to: me.address, amount_yip: "1", nonce: "5", fee: "1000",
               expires_at_ms: String(T + 360000), chain_time_ms: String(T), max_tx_ttl_ms: "3600000" };
const signed = okCall("sign_transfer", base);
check(signed.chain_id === CHAIN, "signs the pinned chain id");
check(call("sign_transfer", { ...base, chain_id: "evil" }).chain_id === CHAIN, "a chain_id argument is ignored");
check(call("sign_transfer", { ...base, fee: "1100001" }).code === "fee_above_limit", "fee above max_fee + max_creation_fee");
check(okCall("sign_transfer", { ...base, fee: "1100000" }).fee === "1100000", "fee at the cap");
check(call("sign_burn", { ...base, fee: "100001" }).code === "fee_above_limit", "burn fee above max_fee");
check(call("sign_transfer", { ...base, expires_at_ms: String(T + 359999) }).code === "window_too_short", "window floor at signing");
check(call("sign_transfer", { ...base, expires_at_ms: String(T + 3600001) }).code === "window_too_long", "window ceiling at signing");
check(call("sign_transfer", { ...base, expires_at_ms: "0" }).code === "window_too_short", "expiry before chain time");
check(call("sign_transfer", { ...base, chain_time_ms: MAX }).code === "window_too_short", "chain time overflow");
check(call("sign_transfer", { ...base, chain_time_ms: undefined }).code === "bad_argument", "chain time required");

// broadcast_status: the portable classification (never an outcome).
const bs = (x) => okCall("broadcast_status", { tx_hex: signed.hex, ...x }).status;
check(bs({ result: { code: "0", hash: signed.comet_hash } }) === "accepted", "CheckTx 0: accepted");
check(bs({ result: { code: "10", hash: signed.comet_hash } }) === "nonce_mismatch", "ERR_NONCE: nonce_mismatch");
check(bs({ result: { code: "5", hash: signed.comet_hash } }) === "rejected", "other CheckTx code: rejected");
check(bs({ result: { code: "0", hash: "AB".repeat(32) } }) === "unknown", "answer for another hash: unknown");
check(bs({ rpc_error: "Internal error tx already exists in cache" }) === "already_known", "cache: already_known");
check(bs({ rpc_error: "mempool is full: number of txs 1 (max: 1)" }) === "rejected", "pre-CheckTx error: rejected");
check(bs({ rpc_error: "broadcast confirmation not received: context deadline exceeded" }) === "unknown", "timeout: unknown");
check(bs({ transport: { request_sent: false } }) === "not_sent", "never sent");
check(bs({ transport: { request_sent: true } }) === "unknown", "sent, no answer: unknown");
check(call("broadcast_status", { tx_hex: signed.hex }).code === "bad_argument", "exactly one source required");

// observe: the §6.2/§6.3 procedure on synthetic answers of one node, identity checked inside.
const acctId = okCall("address_parse", { address: me.address }).account_id;
const ans = (height, obj) => ({ height: String(height), value: JSON.stringify(obj) });
const chainAns = (height, t, chain = CHAIN, genesis = GENESIS) => ans(height, { chain_id: chain, height: String(height),
  genesis_hash: genesis, last_block_time_ms: String(t), total_supply: "1", total_minted: "1", total_burned: "0",
  query_api: "1" });
const expiresAt = T + 360000;
const txAns = (height, incs = []) => ans(height, { tx_id: signed.tx_id, executed: incs.some((c) => c === 0),
  inclusions: incs.map((c, i) => ({ height: String(i + 1), index: 0, code: c, code_name: c ? "ERR" : "OK" })) });
const accAns = (height, nonce) => ans(height, { address: me.address, account_id: acctId, exists: true, balance: "9",
                                                nonce: String(nonce) });
const exAns = (height, id) => ans(height, id ? { sender: me.address, nonce: "5", exists: true, tx_id: id, height: "3", index: 0 }
                                             : { sender: me.address, nonce: "5", exists: false });
const obs = (x) => call("observe", { tx_hex: signed.hex, comet_network: CHAIN, ...x });
let o = obs({});
check(o.outcome === "unknown" && o.next_query.path === "/tx/" + signed.tx_id, "first query is /tx");
o = obs({ tx: txAns(10, [0]) });
check(o.outcome === "unknown" && o.next_query.path === "/chain", "no conclusion before the chain view");
check(obs({ tx: txAns(10, [0]), chain: chainAns(10, 5) }).outcome === "executed", "executed");
check(obs({ tx: txAns(10, [9]), chain: chainAns(10, expiresAt) }).outcome === "pending", "failed inclusion + T == expires: pending");
o = obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1) });
check(o.outcome === "unknown" && o.next_query.path === "/account/" + me.address, "then the account");
check(obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1), account: accAns(9, 5) }).outcome === "unknown", "account below H");
o = obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1), account: accAns(10, 5) });
check(o.outcome === "not_executed" && o.next_query === null, "proven non-execution");
o = obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1), account: accAns(10, 6) });
check(o.next_query.path === `/executed/${me.address}/5`, "nonce used: ask /executed");
check(obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1), account: accAns(10, 6), executed: exAns(10, "c".repeat(64)) })
      .outcome === "superseded", "superseded");
check(obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1), account: accAns(10, 6), executed: exAns(10, null) }).outcome
      === "unknown", "inconsistent node");
// Identity inside observe (review H-A): another genesis or network is refused, never decided.
check(obs({ tx: txAns(10), chain: chainAns(10, expiresAt + 1, CHAIN, "b".repeat(64)), account: accAns(10, 5) }).code
      === "identity_mismatch", "wrong genesis hash: refused");
check(obs({ tx: txAns(10, [0]), chain: chainAns(10, 5, CHAIN, "b".repeat(64)) }).code === "identity_mismatch",
      "wrong genesis hash: no executed either");
check(obs({ comet_network: "other", tx: txAns(10), chain: chainAns(10, expiresAt + 1), account: accAns(10, 5) }).code
      === "identity_mismatch", "wrong CometBFT network: refused");
check(call("observe", { tx_hex: signed.hex, tx: txAns(10), chain: chainAns(10, 1) }).code === "bad_argument",
      "comet_network is required with a chain answer");

// check_identity with the session pin.
check(okCall("check_identity", { chain: chainAns(10, 1), comet_network: CHAIN }).chain_id === CHAIN, "identity ok");
check(call("check_identity", { chain: chainAns(10, 1, CHAIN, "b".repeat(64)), comet_network: CHAIN }).code
      === "identity_mismatch", "genesis substitution");

// A transaction of another chain cannot be observed under this pin.
okCall("configure_network", { chain_id: "yapchain-testnet-3", genesis_hash: GENESIS, heartbeat_s: "300" });
check(call("observe", { tx_hex: signed.hex, comet_network: "yapchain-testnet-3" }).code === "identity_mismatch",
      "transaction of another chain refused");

// Handle cap.
okCall("destroy_all");
let capped = 0;
for (let i = 0; i < 70; i++) if (call("from_seed_for_tests", { seed_hex: "00".repeat(32) }).code === "too_many_handles") capped++;
check(capped === 6, `at most 64 live handles (${capped} refused)`);
check(okCall("destroy_all").destroyed === 64, "destroy_all");

console.log(`${checks - fails}/${checks} wasm checks passed; randombytes=${info.randombytes} sodium=${info.sodium_version}`);
process.exit(fails ? 1 : 0);
