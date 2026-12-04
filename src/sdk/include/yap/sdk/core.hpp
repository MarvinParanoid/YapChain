// SPDX-License-Identifier: Apache-2.0
//
// YapChain SDK, portable core (M2.11a). No network, no filesystem, no LMDB/CometBFT/ABCI: wallet-only consumers and
// the browser (WebAssembly) build need only this library. Everything here delegates to the audited libraries
// (yap::crypto, yap::tx, yap::wallet, yap::codec); the SDK adds types and checks, never its own cryptography or
// encoding. Pre-1.0: the API may change between versions; no ABI stability is promised.
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

#include "yap/common/bytes.hpp"
#include "yap/crypto/address.hpp"
#include "yap/crypto/ed25519.hpp"
#include "yap/wallet/keystore.hpp"

namespace yap::sdk {

inline constexpr int kSdkApiVersion = 1;
inline constexpr std::string_view kTestnetHrp = "tyap";
inline constexpr std::uint64_t kYip = 1'000'000;  ///< 1 YAP in yip

enum class ErrorCode {
    InvalidAddress,
    InvalidAmount,
    InvalidChainId,
    InvalidTransaction,
    FeeAboveLimit,
    WindowTooShort,
    WindowTooLong,
    KeystoreWrongPassword,
    KeystoreInvalid,
    IdentityMismatch,   ///< chain id or genesis hash of the node differ from the pinned ones
    NetworkUnavailable, ///< nothing could be observed (the state of any transaction is unchanged)
    InconsistentAnswer, ///< the node answered something that cannot be right; nothing is concluded
    InvalidEndpoint,    ///< the RPC URL is not usable (scheme, credentials in the URL, syntax)
    JournalIo,          ///< the journal file cannot be opened, locked, read, written or synced
    JournalCorrupt,     ///< the journal holds a record that is not a valid entry (never silently skipped)
};
[[nodiscard]] std::string_view to_string(ErrorCode c) noexcept;
/// Stable machine identifier of a code ("invalid_address", ...), part of the SDK contract (JSON/WASM interfaces).
[[nodiscard]] std::string_view code_name(ErrorCode c) noexcept;

class Error : public std::runtime_error {
public:
    Error(ErrorCode code, const std::string& what) : std::runtime_error(what), code_(code) {}
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }

private:
    ErrorCode code_;
};

/// A YapChain address (Bech32m, docs/protocol.md §5.3), validated on construction.
class Address {
public:
    [[nodiscard]] static Address parse(std::string_view text, std::string_view hrp = kTestnetHrp);
    [[nodiscard]] static Address from_account_id(const crypto::AccountId& id, std::string_view hrp = kTestnetHrp);
    [[nodiscard]] static Address from_public_key(const crypto::PublicKey& pk, std::string_view hrp = kTestnetHrp);
    [[nodiscard]] const std::string& str() const noexcept { return text_; }
    [[nodiscard]] const crypto::AccountId& account_id() const noexcept { return id_; }
    bool operator==(const Address& o) const noexcept { return text_ == o.text_; }

private:
    Address(std::string text, const crypto::AccountId& id) : text_(std::move(text)), id_(id) {}
    std::string text_;
    crypto::AccountId id_{};
};

/// An exact amount in yip (u64). Parsing accepts integer yip or a decimal YAP amount ("1.5YAP"); never floats.
struct Amount {
    std::uint64_t yip = 0;
    [[nodiscard]] static Amount parse(std::string_view text);
    [[nodiscard]] std::string format() const;  ///< "1.500000 YAP (1500000 yip)"
    bool operator==(const Amount&) const = default;
};

/// A signing account. The secret stays in libsodium guarded memory; move-only.
class Account {
public:
    /// Decrypts an encrypted keystore (ADR-0024). Throws Error(KeystoreWrongPassword | KeystoreInvalid).
    [[nodiscard]] static Account unlock(std::string_view keystore_json, std::string_view password);
    /// Deterministic account from a raw 32-byte Ed25519 seed (reference vectors, interop tests). Wallets keep
    /// keys in keystores; this does not define a mnemonic or export format.
    [[nodiscard]] static Account from_seed(const crypto::Seed& seed);
    [[nodiscard]] const crypto::PublicKey& public_key() const noexcept { return key_.public_key(); }
    [[nodiscard]] Address address(std::string_view hrp = kTestnetHrp) const;
    [[nodiscard]] const crypto::SecretKey& secret() const noexcept { return key_; }

private:
    explicit Account(crypto::SecretKey key) : key_(std::move(key)) {}
    crypto::SecretKey key_;
};

/// Encrypted keystore documents (ADR-0024: Argon2id + XChaCha20-Poly1305, unchanged parameters and format).
struct NewKeystore {
    std::string json;
    Address address;
};
/// A fresh key from the OS CSPRNG, encrypted under `password` at the CLI's level (MODERATE) unless given otherwise.
[[nodiscard]] NewKeystore create_keystore(std::string_view password,
                                          const wallet::KdfParams& kdf = wallet::KdfParams::moderate(),
                                          std::string_view hrp = kTestnetHrp);
/// Public part, readable without the password (address, public key). Throws Error(KeystoreInvalid).
[[nodiscard]] Address keystore_address(std::string_view keystore_json, std::string_view hrp = kTestnetHrp);

/// The fee parameters of a network (application query `/params`).
struct FeeSchedule {
    std::uint64_t min_fee = 0;
    std::uint64_t account_creation_fee = 0;
};
/// Local bounds the caller is willing to pay; values from a node are never trusted beyond them (contract §4).
struct FeeLimits {
    std::uint64_t max_fee = 100'000;               ///< 0.1 YAP
    std::uint64_t max_creation_fee = 1'000'000;    ///< 1 YAP
};
/// The fee to sign for a transfer: min_fee, plus account_creation_fee when the recipient does not exist yet.
/// Throws Error(FeeAboveLimit) when the network's schedule (an untrusted node answer) exceeds the local limits or the
/// sum overflows.
[[nodiscard]] std::uint64_t transfer_fee(const FeeSchedule& schedule, bool recipient_exists, const FeeLimits& limits = {});

/// expires_at_ms from the node's consensus time (contract §5): window >= heartbeat + 60 s, <= max_tx_ttl.
/// Never from the local clock. `heartbeat_s` must be the network's real heartbeat (production: 300 s; lowering it
/// lowers the §5 floor). Throws Error(WindowTooShort | WindowTooLong), and Error(InconsistentAnswer) if the chain time
/// is so large that the expiry would overflow u64.
[[nodiscard]] std::uint64_t expiry_from_chain_time(std::uint64_t last_block_time_ms, std::uint64_t window_s,
                                                   std::uint64_t heartbeat_s = 300, std::uint64_t max_tx_ttl_ms = 3'600'000);

struct TransferSpec {
    std::string chain_id;
    Address to;
    Amount amount;
    std::uint64_t nonce = 0;
    std::uint64_t fee = 0;
    std::uint64_t expires_at_ms = 0;
    std::string memo;
};
struct BurnSpec {
    std::string chain_id;
    Amount amount;
    std::uint64_t nonce = 0;
    std::uint64_t fee = 0;
    std::uint64_t expires_at_ms = 0;
    std::string memo;  ///< raw bytes, at most tx::kMemoCeiling
};

/// The exact signed bytes and both identifiers (contract §3). Persist `bytes` before broadcasting; resubmit only them.
struct SignedTransaction {
    Bytes bytes;
    std::string tx_id;       ///< H_tag("YAP/txid/v1", bytes), 64 lower-case hex
    std::string comet_hash;  ///< SHA-256(bytes), 64 upper-case hex
    std::string chain_id;
    Address sender;
    std::uint64_t nonce = 0;
    std::uint64_t fee = 0;
    std::uint64_t expires_at_ms = 0;
    /// Strictly decodes signed bytes (e.g. reloaded from a journal) and recomputes the identifiers.
    [[nodiscard]] static SignedTransaction from_bytes(ByteView bytes, std::string_view hrp = kTestnetHrp);
    [[nodiscard]] std::string hex() const;
};

[[nodiscard]] SignedTransaction sign_transfer(const Account& from, const TransferSpec& spec,
                                              std::string_view hrp = kTestnetHrp);
[[nodiscard]] SignedTransaction sign_burn(const Account& from, const BurnSpec& spec, std::string_view hrp = kTestnetHrp);

}  // namespace yap::sdk
