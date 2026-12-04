// SPDX-License-Identifier: Apache-2.0
#include "yap/sdk/core.hpp"

#include "yap/codec/ycs.hpp"
#include "yap/common/checked.hpp"
#include "yap/common/hex.hpp"
#include "yap/crypto/domains.hpp"
#include "yap/crypto/hash.hpp"
#include "yap/tx/chain_id.hpp"
#include "yap/tx/transaction.hpp"
#include "yap/wallet/amount.hpp"

namespace yap::sdk {

std::string_view to_string(ErrorCode c) noexcept {
    switch (c) {
        case ErrorCode::InvalidAddress: return "invalid address";
        case ErrorCode::InvalidAmount: return "invalid amount";
        case ErrorCode::InvalidChainId: return "invalid chain id";
        case ErrorCode::InvalidTransaction: return "invalid transaction";
        case ErrorCode::FeeAboveLimit: return "fee above the local limit";
        case ErrorCode::WindowTooShort: return "admission window too short";
        case ErrorCode::WindowTooLong: return "admission window too long";
        case ErrorCode::KeystoreWrongPassword: return "wrong password or corrupted keystore";
        case ErrorCode::KeystoreInvalid: return "invalid keystore";
        case ErrorCode::IdentityMismatch: return "network identity mismatch";
        case ErrorCode::NetworkUnavailable: return "network unavailable";
        case ErrorCode::InconsistentAnswer: return "inconsistent node answer";
        case ErrorCode::InvalidEndpoint: return "invalid RPC endpoint";
        case ErrorCode::JournalIo: return "journal I/O error";
        case ErrorCode::JournalCorrupt: return "corrupt journal";
    }
    return "unknown";
}

std::string_view code_name(ErrorCode c) noexcept {
    switch (c) {
        case ErrorCode::InvalidAddress: return "invalid_address";
        case ErrorCode::InvalidAmount: return "invalid_amount";
        case ErrorCode::InvalidChainId: return "invalid_chain_id";
        case ErrorCode::InvalidTransaction: return "invalid_transaction";
        case ErrorCode::FeeAboveLimit: return "fee_above_limit";
        case ErrorCode::WindowTooShort: return "window_too_short";
        case ErrorCode::WindowTooLong: return "window_too_long";
        case ErrorCode::KeystoreWrongPassword: return "keystore_wrong_password";
        case ErrorCode::KeystoreInvalid: return "keystore_invalid";
        case ErrorCode::IdentityMismatch: return "identity_mismatch";
        case ErrorCode::NetworkUnavailable: return "network_unavailable";
        case ErrorCode::InconsistentAnswer: return "inconsistent_answer";
        case ErrorCode::InvalidEndpoint: return "invalid_endpoint";
        case ErrorCode::JournalIo: return "journal_io";
        case ErrorCode::JournalCorrupt: return "journal_corrupt";
    }
    return "unknown";
}

namespace {
std::string upper(std::string s) {
    for (auto& c : s) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}
}  // namespace

Address Address::parse(std::string_view text, std::string_view hrp) {
    auto id = crypto::decode_address(text, hrp);
    if (!id) throw Error(ErrorCode::InvalidAddress, std::string(crypto::to_string(id.error())));
    return Address(std::string(text), id.value());
}

Address Address::from_account_id(const crypto::AccountId& id, std::string_view hrp) {
    return Address(crypto::encode_address(hrp, id), id);
}

Address Address::from_public_key(const crypto::PublicKey& pk, std::string_view hrp) {
    return from_account_id(crypto::account_id_from_public_key(pk), hrp);
}

Amount Amount::parse(std::string_view text) {
    const auto v = wallet::parse_amount(text);
    if (!v) throw Error(ErrorCode::InvalidAmount, "invalid amount '" + std::string(text) + "'");
    return Amount{*v};
}

std::string Amount::format() const { return wallet::format_amount(yip); }

Account Account::unlock(std::string_view keystore_json, std::string_view password) {
    auto k = wallet::unlock_keystore(keystore_json, password, wallet::KeyPurpose::Account);
    if (!k) {
        const bool pw = k.error() == wallet::KeystoreError::WrongPasswordOrCorrupted;
        throw Error(pw ? ErrorCode::KeystoreWrongPassword : ErrorCode::KeystoreInvalid,
                    std::string(wallet::to_string(k.error())));
    }
    return Account(std::move(k).value());
}

Account Account::from_seed(const crypto::Seed& seed) { return Account(crypto::SecretKey::from_seed(seed)); }

Address Account::address(std::string_view hrp) const { return Address::from_public_key(key_.public_key(), hrp); }

NewKeystore create_keystore(std::string_view password, const wallet::KdfParams& kdf, std::string_view hrp) {
    auto k = wallet::create_keystore(password, wallet::KeyPurpose::Account, kdf);
    return NewKeystore{std::move(k.json), Address::from_account_id(k.info.account_id, hrp)};
}

Address keystore_address(std::string_view keystore_json, std::string_view hrp) {
    auto info = wallet::read_key_info(keystore_json);
    if (!info) throw Error(ErrorCode::KeystoreInvalid, std::string(wallet::to_string(info.error())));
    return Address::from_account_id(info.value().account_id, hrp);
}

std::uint64_t transfer_fee(const FeeSchedule& s, bool recipient_exists, const FeeLimits& limits) {
    if (s.min_fee > limits.max_fee) {
        throw Error(ErrorCode::FeeAboveLimit, "network min_fee " + std::to_string(s.min_fee) + " exceeds the local limit " +
                                                  std::to_string(limits.max_fee));
    }
    if (!recipient_exists && s.account_creation_fee > limits.max_creation_fee) {
        throw Error(ErrorCode::FeeAboveLimit, "account_creation_fee " + std::to_string(s.account_creation_fee) +
                                                  " exceeds the local limit " + std::to_string(limits.max_creation_fee));
    }
    const auto total = checked_add(s.min_fee, recipient_exists ? 0 : s.account_creation_fee);
    if (!total) throw Error(ErrorCode::FeeAboveLimit, "fee overflows u64");
    return *total;
}

std::uint64_t expiry_from_chain_time(std::uint64_t last_block_time_ms, std::uint64_t window_s, std::uint64_t heartbeat_s,
                                     std::uint64_t max_tx_ttl_ms) {
    const auto floor_s = checked_add(heartbeat_s, 60);
    if (!floor_s || window_s < *floor_s) {
        throw Error(ErrorCode::WindowTooShort, "window " + std::to_string(window_s) + " s is below heartbeat + 60 s, contract §5");
    }
    // Compare before multiplying: window_s * 1000 must not wrap (a wrapped product would pass every check).
    if (window_s > max_tx_ttl_ms / 1000) throw Error(ErrorCode::WindowTooLong, "window exceeds max_tx_ttl_ms");
    const auto expiry = checked_add(last_block_time_ms, window_s * 1000);
    if (!expiry) throw Error(ErrorCode::InconsistentAnswer, "chain time + window overflows u64");
    return *expiry;
}

namespace {
SignedTransaction finish(const tx::SignedTx& stx, std::string_view hrp) {
    SignedTransaction out{.bytes = ycs::encode(stx),
                          .tx_id = {},
                          .comet_hash = {},
                          .chain_id = stx.body.chain_id,
                          .sender = Address::from_public_key(stx.body.sender_pubkey, hrp),
                          .nonce = stx.body.nonce,
                          .fee = stx.body.fee,
                          .expires_at_ms = stx.body.expires_at_ms};
    out.tx_id = to_hex(tx::tx_id(out.bytes));
    out.comet_hash = upper(to_hex(crypto::sha256(out.bytes)));
    return out;
}

tx::TxBody base_body(const Account& from, const std::string& chain_id, std::uint64_t nonce, std::uint64_t fee,
                     std::uint64_t expires) {
    if (!tx::is_valid_chain_id(chain_id)) throw Error(ErrorCode::InvalidChainId, "invalid chain id '" + chain_id + "'");
    tx::TxBody b;
    b.chain_id = chain_id;
    b.sender_pubkey = from.public_key();
    b.nonce = nonce;
    b.fee = fee;
    b.expires_at_ms = expires;
    return b;
}
void set_memo(tx::TxBody& b, std::string_view memo) {
    if (memo.size() > tx::kMemoCeiling) {
        throw Error(ErrorCode::InvalidTransaction, "memo exceeds " + std::to_string(tx::kMemoCeiling) + " bytes");
    }
    b.memo.assign(memo.begin(), memo.end());
}
}  // namespace

SignedTransaction sign_transfer(const Account& from, const TransferSpec& spec, std::string_view hrp) {
    if (spec.amount.yip == 0) throw Error(ErrorCode::InvalidAmount, "amount must be positive");
    auto b = base_body(from, spec.chain_id, spec.nonce, spec.fee, spec.expires_at_ms);
    set_memo(b, spec.memo);
    b.payload = tx::Transfer{spec.to.account_id(), spec.amount.yip};
    return finish(tx::sign_tx(std::move(b), from.secret()), hrp);
}

SignedTransaction sign_burn(const Account& from, const BurnSpec& spec, std::string_view hrp) {
    if (spec.amount.yip == 0) throw Error(ErrorCode::InvalidAmount, "amount must be positive");
    auto b = base_body(from, spec.chain_id, spec.nonce, spec.fee, spec.expires_at_ms);
    set_memo(b, spec.memo);
    b.payload = tx::Burn{spec.amount.yip};
    return finish(tx::sign_tx(std::move(b), from.secret()), hrp);
}

SignedTransaction SignedTransaction::from_bytes(ByteView bytes, std::string_view hrp) {
    auto stx = tx::decode_signed_tx(bytes);
    if (!stx) throw Error(ErrorCode::InvalidTransaction, "not a valid signed transaction");
    if (!crypto::verify_prefixed(stx.value().body.sender_pubkey, crypto::sign_prefix::kTx, ycs::encode(stx.value().body),
                                 stx.value().signature)) {
        throw Error(ErrorCode::InvalidTransaction, "the transaction signature is invalid");
    }
    auto out = finish(stx.value(), hrp);
    if (Bytes(bytes.begin(), bytes.end()) != out.bytes) {
        throw Error(ErrorCode::InvalidTransaction, "bytes are not in canonical encoding");
    }
    return out;
}

std::string SignedTransaction::hex() const { return to_hex(bytes); }

}  // namespace yap::sdk
