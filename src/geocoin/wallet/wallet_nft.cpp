#include "geocoin/wallet/wallet.hpp"
#include "geocoin/wallet/wallet_internal.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/encryption.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include "geocoin/utils/logger.hpp"
#include "geocoin/utils/secure_memory.hpp"
#include "geocoin/utils/u64_math.hpp"
#include "geocoin/consensus/consensus.hpp"
#include <cerrno>
#include <cstdlib>
#if defined(_WIN32)
#include "geocoin/utils/windows_secure_file.hpp"
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif
#include <sstream>
#include <openssl/rand.h>
#include "geocoin/crypto/ioke_sha256.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <set>
#include <filesystem>
#include <limits>
#include <new>
#include <chrono>

namespace geocoin::wallet {

namespace {
bool witnesses_populated(const core::Transaction& tx) {
    if (tx.inputs.empty() || tx.witnesses.size() != tx.inputs.size()) {
        return false;
    }
    for (const auto& w : tx.witnesses) {
        if (w.signature.empty() || w.public_key.empty()) {
            return false;
        }
    }
    return true;
}

bool within_max_tx_size(const core::Transaction& tx) {
    try {
        return tx.serialize().size() <= consensus::params::MAX_TX_SIZE;
    } catch (...) {
        return false;
    }
}
} // namespace

bool Wallet::create_nft_create(
    const nft::NFTMetadata& metadata,
    uint32_t royalty_percent,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    core::Transaction& tx,
    std::span<const core::Transaction> pending
) {
    if (!chain_state) {
        return false;
    }
    if (fee < consensus::params::MIN_TX_FEE || royalty_percent > 10000) {
        return false;
    }

    const Address creator = get_address();
    if (creator.empty() || !crypto::verify_address(creator)) {
        return false;
    }
    bytes owner_key;
    utils::ScopedContainerCleanser owner_key_cleanser(owner_key);
    auto utxos = select_utxos_for_address(
        creator,
        static_cast<Amount>(consensus::params::DUST_LIMIT),
        fee,
        chain_state,
        &owner_key,
        pending
    );
    if (utxos.empty() || utxos.size() > consensus::params::MAX_TX_INPUTS || owner_key.size() != 32) {
        return false;
    }

    Amount total_input = 0;
    for (const auto& u : utxos) {
        if (!checked_accumulate_nonnegative(total_input, u.value)) {
            return false;
        }
    }
    if (total_input <= fee) {
        return false;
    }

    core::Transaction built;
    built.version = 2;
    built.type = core::TransactionType::NFT_CREATE;
    built.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    built.lock_time = 0;

    for (const auto& u : utxos) {
        core::TxInput input;
        input.prev_tx_hash = u.tx_hash;
        input.vout = u.vout;
        built.inputs.push_back(input);
    }

    Amount change = 0;
    if (!checked_sub_amount(total_input, fee, change)) {
        return false;
    }
    if (change < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
        return false;
    }
    core::TxOutput out_change;
    out_change.value = change;
    out_change.address = utxos[0].address;
    built.outputs.push_back(out_change);

    nft::NFTCreationTransaction p;
    p.metadata = metadata;
    p.nft_id = metadata.calculate_hash();
    p.creator_address = creator;
    p.royalty_percent = royalty_percent;
    p.signature.clear();

    built.nft_create = p;
    if (!within_max_tx_size(built)) {
        return false;
    }

    const bytes unsigned_payload = p.serialize_for_signing();
    const Hash256 msg32 = crypto::sha256(unsigned_payload);
    if (auto expanded = get_expanded_keypair(creator)) {
        p.signature = crypto::sign_recoverable_message(msg32, *expanded);
        built.nft_create = p;
        built.sign(*expanded);
    } else {
        p.signature = crypto::sign_recoverable_message(msg32, owner_key);
        built.nft_create = p;
        built.sign(owner_key);
    }
    if (p.signature.empty() || !witnesses_populated(built) || !within_max_tx_size(built)) {
        return false;
    }

    WalletTransaction wtx;
    wtx.tx = built;
    wtx.tx_hash = built.get_hash();
    wtx.block_height = 0;
    wtx.timestamp = built.timestamp;
    if (!checked_sub_amount(0, fee, wtx.amount)) {
        return false;
    }
    wtx.fee = static_cast<uint64_t>(fee);
    wtx.is_coinbase = false;
    wtx.memo = "";

    tx = std::move(built);
    const_cast<Wallet*>(this)->add_transaction(wtx);
    const_cast<Wallet*>(this)->mark_address_used(creator);

    return true;
}

bool Wallet::create_nft_transfer(
    const Hash256& nft_id,
    const Address& to,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    core::Transaction& tx,
    std::span<const core::Transaction> pending
) {
    if (!chain_state) {
        return false;
    }
    if (fee < consensus::params::MIN_TX_FEE) {
        return false;
    }
    if (to.empty() || !crypto::verify_address(to)) {
        return false;
    }

    const Address owner = chain_state->get_nft_owner(nft_id);
    if (owner.empty() || !crypto::verify_address(owner)) {
        return false;
    }

    bytes owner_key;
    utils::ScopedContainerCleanser owner_key_cleanser(owner_key);
    auto utxos = select_utxos_for_address(
        owner,
        static_cast<Amount>(consensus::params::DUST_LIMIT),
        fee,
        chain_state,
        &owner_key,
        pending
    );
    if (utxos.empty() || utxos.size() > consensus::params::MAX_TX_INPUTS || owner_key.size() != 32) {
        return false;
    }

    Amount total_input = 0;
    for (const auto& u : utxos) {
        if (!checked_accumulate_nonnegative(total_input, u.value)) {
            return false;
        }
    }
    if (total_input <= fee) {
        return false;
    }

    core::Transaction built;
    built.version = 2;
    built.type = core::TransactionType::NFT_TRANSFER;
    built.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    built.lock_time = 0;

    for (const auto& u : utxos) {
        core::TxInput input;
        input.prev_tx_hash = u.tx_hash;
        input.vout = u.vout;
        built.inputs.push_back(input);
    }

    Amount change = 0;
    if (!checked_sub_amount(total_input, fee, change)) {
        return false;
    }
    if (change < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
        return false;
    }
    core::TxOutput out_change;
    out_change.value = change;
    out_change.address = utxos[0].address;
    built.outputs.push_back(out_change);

    nft::NFTTransferTransaction p;
    p.nft_id = nft_id;
    p.from = owner;
    p.to = to;
    p.fee = fee;
    p.signature.clear();

    built.nft_transfer = p;
    if (!within_max_tx_size(built)) {
        return false;
    }

    const bytes unsigned_payload = p.serialize_for_signing();
    const Hash256 msg32 = crypto::sha256(unsigned_payload);
    if (auto expanded = get_expanded_keypair(owner)) {
        p.signature = crypto::sign_recoverable_message(msg32, *expanded);
        built.nft_transfer = p;
        built.sign(*expanded);
    } else {
        p.signature = crypto::sign_recoverable_message(msg32, owner_key);
        built.nft_transfer = p;
        built.sign(owner_key);
    }
    if (p.signature.empty() || !witnesses_populated(built) || !within_max_tx_size(built)) {
        return false;
    }

    WalletTransaction wtx;
    wtx.tx = built;
    wtx.tx_hash = built.get_hash();
    wtx.block_height = 0;
    wtx.timestamp = built.timestamp;
    if (!checked_sub_amount(0, fee, wtx.amount)) {
        return false;
    }
    wtx.fee = static_cast<uint64_t>(fee);
    wtx.is_coinbase = false;
    wtx.memo = "";

    tx = std::move(built);
    const_cast<Wallet*>(this)->add_transaction(wtx);
    const_cast<Wallet*>(this)->mark_address_used(owner);

    return true;
}

bool Wallet::create_nft_burn(
    const Hash256& nft_id,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    core::Transaction& tx,
    std::span<const core::Transaction> pending
) {
    if (!chain_state) {
        return false;
    }
    if (fee < consensus::params::MIN_TX_FEE) {
        return false;
    }

    const Address owner = chain_state->get_nft_owner(nft_id);
    if (owner.empty() || !crypto::verify_address(owner)) {
        return false;
    }

    bytes owner_key;
    utils::ScopedContainerCleanser owner_key_cleanser(owner_key);
    auto utxos = select_utxos_for_address(owner, 0, fee, chain_state, &owner_key, pending);
    if (utxos.empty() || utxos.size() > consensus::params::MAX_TX_INPUTS || owner_key.size() != 32) {
        return false;
    }

    Amount total_input = 0;
    for (const auto& u : utxos) {
        if (!checked_accumulate_nonnegative(total_input, u.value)) {
            return false;
        }
    }
    if (total_input < fee) {
        return false;
    }

    core::Transaction built;
    built.version = 2;
    built.type = core::TransactionType::NFT_BURN;
    built.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    built.lock_time = 0;

    for (const auto& u : utxos) {
        core::TxInput input;
        input.prev_tx_hash = u.tx_hash;
        input.vout = u.vout;
        built.inputs.push_back(input);
    }

    Amount change = 0;
    if (!checked_sub_amount(total_input, fee, change)) {
        return false;
    }
    if (change > 0 && change < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
        fee = total_input;
        change = 0;
    }
    if (change > 0) {
        core::TxOutput out_change;
        out_change.value = change;
        out_change.address = utxos[0].address;
        built.outputs.push_back(out_change);
    }

    nft::NFTBurnTransaction p;
    p.nft_id = nft_id;
    p.owner = owner;
    p.fee = fee;
    p.signature.clear();

    built.nft_burn = p;
    if (!within_max_tx_size(built)) {
        return false;
    }

    const bytes unsigned_payload = p.serialize_for_signing();
    const Hash256 msg32 = crypto::sha256(unsigned_payload);
    if (auto expanded = get_expanded_keypair(owner)) {
        p.signature = crypto::sign_recoverable_message(msg32, *expanded);
        built.nft_burn = p;
        built.sign(*expanded);
    } else {
        p.signature = crypto::sign_recoverable_message(msg32, owner_key);
        built.nft_burn = p;
        built.sign(owner_key);
    }
    if (p.signature.empty() || !witnesses_populated(built) || !within_max_tx_size(built)) {
        return false;
    }

    WalletTransaction wtx;
    wtx.tx = built;
    wtx.tx_hash = built.get_hash();
    wtx.block_height = 0;
    wtx.timestamp = built.timestamp;
    if (!checked_sub_amount(0, fee, wtx.amount)) {
        return false;
    }
    wtx.fee = static_cast<uint64_t>(fee);
    wtx.is_coinbase = false;
    wtx.memo = "";

    tx = std::move(built);
    const_cast<Wallet*>(this)->add_transaction(wtx);
    const_cast<Wallet*>(this)->mark_address_used(owner);

    return true;
}

} // namespace geocoin::wallet
