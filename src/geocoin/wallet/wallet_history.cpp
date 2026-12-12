#include "geocoin/wallet/wallet.hpp"
#include "geocoin/wallet/wallet_internal.hpp"
#include "geocoin/utils/u64_math.hpp"

#include <algorithm>
#include <cstddef>

namespace geocoin::wallet {

void Wallet::rebuild_tx_index_locked() {
    tx_index_.clear();
    tx_index_.reserve(transactions_.size());
    for (size_t i = 0; i < transactions_.size(); ++i) {
        tx_index_[transactions_[i].tx_hash] = i;
    }
}

bool Wallet::get_transaction(const Hash256& txid, WalletTransaction& result) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = tx_index_.find(txid);
    if (it == tx_index_.end()) return false;
    result = transactions_[it->second];
    return true;
}

WalletHistorySnapshot Wallet::get_history_snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    WalletHistorySnapshot result;
    result.transactions = transactions_;
    result.scanned_height = last_scanned_height_;
    result.scanned_hash = last_scanned_block_hash_;
    for (const auto& [address, info] : keys_) {
        result.addresses.push_back(address);
        result.spendable_addresses.push_back(address);
    }
    for (const auto& [address, config] : multisig_addresses_) result.addresses.emplace_back(address);
    return result;
}

void Wallet::mark_broadcast_transaction(const Hash256& txid) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = tx_index_.find(txid);
    if (found != tx_index_.end()) { transactions_[found->second].broadcast = true; ++wallet_revision_; }
}

void Wallet::add_transaction(const WalletTransaction& wallet_tx) {
    Hash256 tx_hash;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = tx_index_.find(wallet_tx.tx_hash);
        const auto previous_received = it == tx_index_.end() ? 0 : transactions_[it->second].received_at;
        if (it != tx_index_.end()) {
            transactions_[it->second] = wallet_tx;
        } else {
            transactions_.push_back(wallet_tx);
            tx_index_[wallet_tx.tx_hash] = transactions_.size() - 1;
        }
        tx_hash = wallet_tx.tx_hash;
        auto& stored = transactions_[tx_index_.at(tx_hash)];
        if (stored.received_at == 0) stored.received_at = previous_received ? previous_received :
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        ++wallet_revision_;
    }

    // Уведомляем UI (как в Bitcoin)
    // ВАЖНО: делаем это вне mutex кошелька, чтобы избежать дедлоков с UI callbacks,
    // которые могут читать состояние кошелька (например, get_transactions()).
    NotifyTransactionChanged(this, tx_hash);
}


std::vector<WalletTransaction> Wallet::get_transactions(
    const Address& address,
    size_t limit,
    size_t offset
) const {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto touches_address = [&](const WalletTransaction& wtx) {
        for (const auto& output : wtx.tx.outputs) {
            if (output.address == address) {
                return true;
            }
        }
        if (!wtx.tx.is_coinbase() && wtx.tx.type != core::TransactionType::ANGLE_COMMITMENT) {
            for (const auto& input : wtx.tx.inputs) {
                const auto prev = tx_index_.find(input.prev_tx_hash);
                if (prev == tx_index_.end()) {
                    continue;
                }
                const auto& prev_outputs = transactions_[prev->second].tx.outputs;
                if (input.vout < prev_outputs.size() && prev_outputs[input.vout].address == address) {
                    return true;
                }
            }
        }
        return false;
    };

    std::vector<WalletTransaction> result;
    size_t matched = 0;

    for (const auto& tx : transactions_) {
        if (!address.empty() && !touches_address(tx)) {
            continue;
        }

        if (matched < offset) {
            ++matched;
            continue;
        }

        result.push_back(tx);
        ++matched;

        if (limit > 0 && result.size() >= limit) {
            break;
        }
    }

    return result;
}

std::vector<WalletTransaction> Wallet::get_recent_transactions(
    const Address& address,
    size_t limit,
    size_t skip
) const {
    std::lock_guard<std::mutex> lock(mutex_);

    // A spend from the address may send nothing back to it, so outputs alone
    // miss it; resolve inputs through earlier wallet transactions as well.
    const auto touches_address = [&](const WalletTransaction& wtx) {
        for (const auto& output : wtx.tx.outputs) {
            if (output.address == address) {
                return true;
            }
        }
        for (const auto& input : wtx.tx.inputs) {
            const auto prev = tx_index_.find(input.prev_tx_hash);
            if (prev == tx_index_.end()) {
                continue;
            }
            const auto& prev_outputs = transactions_[prev->second].tx.outputs;
            if (input.vout < prev_outputs.size() && prev_outputs[input.vout].address == address) {
                return true;
            }
        }
        return false;
    };

    std::vector<WalletTransaction> result;
    size_t skipped = 0;
    for (auto it = transactions_.rbegin(); it != transactions_.rend(); ++it) {
        if (limit > 0 && result.size() >= limit) {
            break;
        }
        if (!address.empty() && !touches_address(*it)) {
            continue;
        }
        if (skipped < skip) {
            ++skipped;
            continue;
        }
        result.push_back(*it);
    }
    std::reverse(result.begin(), result.end());
    return result;
}

bool Wallet::discard_unconfirmed_transaction(const Hash256& tx_hash) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = tx_index_.find(tx_hash);
        if (it == tx_index_.end() || transactions_[it->second].block_height != 0) {
            return false;
        }
        transactions_.erase(transactions_.begin() + static_cast<std::ptrdiff_t>(it->second));
        rebuild_tx_index_locked();
        ++wallet_revision_;
    }
    NotifyTransactionChanged(this, tx_hash);
    return true;
}

int64_t Wallet::get_debit(WalletTransaction& wtx, std::shared_ptr<state::ChainState> chain_state) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return get_debit_locked(wtx, chain_state);
}

int64_t Wallet::get_debit_locked(WalletTransaction& wtx, std::shared_ptr<state::ChainState> chain_state) const {
    // Возвращаем кэшированное значение, если доступно (как в Bitcoin)
    if (wtx.debit_cached) {
        return wtx.debit_cache;
    }

    // Коинбейс и ANGLE_COMMITMENT не имеют UTXO дебита
    if (wtx.is_coinbase || wtx.tx.type == core::TransactionType::ANGLE_COMMITMENT) {
        wtx.debit_cache = 0;
        wtx.debit_cached = true;
        return 0;
    }

    int64_t debit = 0;
    bool all_inputs_resolved = true;

    const auto accumulate_if_owned = [&](const Address& in_addr, Amount value) -> bool {
        if (keys_.find(in_addr) != keys_.end() ||
            multisig_addresses_.find(in_addr.str()) != multisig_addresses_.end()) {
            if (!checked_accumulate_nonnegative(debit, value)) {
                wtx.debit_cache = 0;
                wtx.debit_cached = false;
                return false;
            }
        }
        return true;
    };

    // Считаем дебит по каждому входу
    for (const auto& input : wtx.tx.inputs) {
        if (input.prev_tx_hash == Hash256{} || input.vout >= 0xFFFFFFFCu) {
            continue;
        }

        // Сначала ищем предыдущую транзакцию в кошельке (быстрый путь)
        bool found = false;
        auto it = tx_index_.find(input.prev_tx_hash);
        if (it != tx_index_.end()) {
            const auto& prev_wtx = transactions_[it->second];
            if (input.vout < prev_wtx.tx.outputs.size()) {
                const auto& prev_output = prev_wtx.tx.outputs[input.vout];
                try {
                    Address in_addr(prev_output.address);
                    if (!accumulate_if_owned(in_addr, prev_output.value)) {
                        return 0;
                    }
                } catch (...) {}
                found = true;
            }
        }

        // Если не найдено в кошельке — пробуем UTXO set, затем историческую транзакцию в chain_state
        if (!found && chain_state) {
            state::UTXO prev_utxo;
            if (chain_state->get_utxo(input.prev_tx_hash, input.vout, prev_utxo)) {
                try {
                    Address in_addr(prev_utxo.address);
                    if (!accumulate_if_owned(in_addr, prev_utxo.value)) {
                        return 0;
                    }
                } catch (...) {}
                found = true;
            } else if (const auto prev_tx = chain_state->get_transaction(input.prev_tx_hash)) {
                if (input.vout < prev_tx->outputs.size()) {
                    const auto& prev_output = prev_tx->outputs[input.vout];
                    try {
                        Address in_addr(prev_output.address);
                        if (!accumulate_if_owned(in_addr, prev_output.value)) {
                            return 0;
                        }
                    } catch (...) {}
                    found = true;
                }
            }
        }

        if (!found) {
            all_inputs_resolved = false;
        }
    }  // Конец внешнего цикла

    // Кэшируем результат только если все входы успешно разрешены
    if (all_inputs_resolved) {
        wtx.debit_cache = debit;
        wtx.debit_cached = true;
    }

    return debit;
}

int64_t Wallet::get_credit(const WalletTransaction& wtx) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return get_credit_locked(wtx);
}

int64_t Wallet::get_credit_locked(const WalletTransaction& wtx) const {
    // Возвращаем кэшированное значение, если доступно (как в Bitcoin)
    if (wtx.credit_cached) {
        return wtx.credit_cache;
    }

    int64_t credit = 0;

    // Считаем кредит по каждому выходу
    for (const auto& output : wtx.tx.outputs) {
        try {
            Address out_addr(output.address);
            if (keys_.find(out_addr) != keys_.end() ||
                multisig_addresses_.find(out_addr.str()) != multisig_addresses_.end()) {
                if (!checked_accumulate_nonnegative(credit, output.value)) {
                    wtx.credit_cache = 0;
                    wtx.credit_cached = true;
                    return 0;
                }
            }
        } catch (...) {}
    }

    // Кэшируем результат (как в Bitcoin)
    wtx.credit_cache = credit;
    wtx.credit_cached = true;

    return credit;
}

} // namespace geocoin::wallet
