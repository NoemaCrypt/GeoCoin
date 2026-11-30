#include "geocoin/core/block.hpp"
#include "geocoin/core/merkle.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/consensus_internal.hpp"
#include "geocoin/utils/logger.hpp"

#include <exception>
#include <set>

// Block validation belongs to consensus. Keeping this definition beside block
// serialization made linking the value-type library pull in consensus rules.
namespace geocoin::core {

bool Block::verify() const {
    if (transactions.empty()) {
        GEO_LOG_ERROR("block", "Block has no transactions");
        return false;
    }
    if (transactions.size() > consensus::params::MAX_BLOCK_TRANSACTIONS) {
        GEO_LOG_ERROR("block", "Block exceeds MAX_BLOCK_TRANSACTIONS");
        return false;
    }
    if (!transactions[0].is_coinbase()) {
        GEO_LOG_ERROR("block", "First transaction is not coinbase");
        return false;
    }
    for (size_t i = 1; i < transactions.size(); ++i) {
        if (transactions[i].is_coinbase()) {
            GEO_LOG_ERROR("block", "Block contains multiple coinbase transactions");
            return false;
        }
    }

    size_t block_size = 0;
    try {
        block_size = serialize().size();
    } catch (const std::exception& e) {
        GEO_LOG_ERROR("block", "Block serialization failed: " << e.what());
        return false;
    } catch (...) {
        GEO_LOG_ERROR("block", "Block serialization failed");
        return false;
    }
    if (block_size > consensus::params::MAX_BLOCK_SIZE) {
        GEO_LOG_ERROR("block", "Block exceeds MAX_BLOCK_SIZE");
        return false;
    }

    // 1. Проверяем корень Меркла
    std::vector<Hash256> hashes;
    hashes.reserve(transactions.size());
    std::set<Hash256> seen_txids;
    for (const auto& tx : transactions) {
        const Hash256 hash = tx.get_hash();
        if (!seen_txids.insert(hash).second) {
            GEO_LOG_ERROR("block", "Duplicate txid in block");
            return false;
        }
        hashes.push_back(hash);
    }

    auto computed_root = compute_merkle_root(hashes);
    if (computed_root != header.merkle_root) {
        GEO_LOG_ERROR("block", "Merkle root mismatch");
        return false;
    }

    const Hash256 computed_witness_commitment = calculate_witness_commitment();
    if (computed_witness_commitment != header.witness_commitment) {
        GEO_LOG_ERROR("block", "Witness commitment mismatch");
        return false;
    }

    // 2. Подписи независимы и проверяются параллельно. Первая ошибка
    // сообщается в порядке транзакций блока, после синтаксической проверки.
    // Block::verify() не знает высоту блока, поэтому историческая совместимость
    // до активации hardening сохраняется; каноничность проверяется по высоте
    // в contextual_check_block() и ChainState::apply_block().
    std::vector<uint8_t> signatures_ok;
    consensus::verify_basic_signatures(transactions, signatures_ok, /*require_canonical=*/false);
    for (size_t i = 0; i < transactions.size(); ++i) {
        const auto& tx = transactions[i];
        consensus::ValidationState state;
        if (!consensus::check_transaction(tx, state)) {
            GEO_LOG_ERROR("block", "Transaction syntax failed (index=" << i
                << "): " << state.get_reject_reason());
            return false;
        }
        if (consensus::transaction_requires_basic_signature(tx) && signatures_ok[i] == 0) {
            GEO_LOG_ERROR("block", "Transaction signature failed (index=" << i << ")");
            return false;
        }
    }

    consensus::ValidationState angle_state;
    if (!consensus::check_block_angle_package(*this, angle_state)) {
        GEO_LOG_ERROR("block", "Block angle package check failed: "
            << angle_state.get_reject_reason());
        return false;
    }

    return true;
}

} // namespace geocoin::core
