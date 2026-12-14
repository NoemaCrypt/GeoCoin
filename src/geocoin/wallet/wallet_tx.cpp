#include "geocoin/wallet/wallet.hpp"
#include "geocoin/wallet/address_funds.hpp"
#include "geocoin/wallet/wallet_internal.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/utils/logger.hpp"
#include "geocoin/utils/secure_memory.hpp"
#include "geocoin/utils/u64_math.hpp"
#include "geocoin/consensus/consensus.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <utility>
#include <vector>

namespace geocoin::wallet {

namespace {
inline bool SyncDebugEnabled() {
    static const bool enabled = (std::getenv("GEOCOIN_SYNC_DEBUG") != nullptr);
    return enabled;
}

bool within_max_tx_size(const core::Transaction& tx) {
    try {
        return tx.serialize().size() <= consensus::params::MAX_TX_SIZE;
    } catch (...) {
        return false;
    }
}
}

Amount Wallet::estimate_required_fee(
    Amount amount,
    std::shared_ptr<state::ChainState> chain_state,
    std::span<const core::Transaction> pending,
    Amount minimum_fee
) const {
    if (amount <= 0) {
        return 0;
    }
    // A caller-supplied fee above the minimum can require more inputs than
    // the minimum would. Select with that fee, so the size estimate below
    // describes the transaction that will actually be built.
    const Amount fee_floor = std::max(consensus::params::MIN_TX_FEE, minimum_fee);
    if (!chain_state) {
        return fee_floor;
    }

    Amount fee = fee_floor;

    for (int i = 0; i < 6; ++i) {
        Amount total_required = 0;
        if (!checked_add_amount(amount, fee, total_required)) {
            return 0;
        }

        auto utxos = select_utxos(amount, fee, chain_state, nullptr, pending);
        if (utxos.empty()) {
            return fee;
        }

        size_t input_count = utxos.size();
        Amount total_input = 0;
        for (const auto& utxo : utxos) {
            if (!checked_accumulate_nonnegative(total_input, utxo.value)) {
                return 0;
            }
        }

        Amount change = 0;
        if (total_input < total_required ||
            !checked_sub_amount(total_input, total_required, change)) {
            return 0;
        }
        size_t output_count = 1; // получатель
        if (change >= static_cast<Amount>(consensus::params::DUST_LIMIT)) {
            output_count += 1; // сдача
        }

        size_t tx_size = consensus::params::TX_BASE_SIZE +
            input_count * consensus::params::TX_INPUT_SIZE +
            output_count * consensus::params::TX_OUTPUT_SIZE;

        const uint64_t rate = static_cast<uint64_t>(consensus::params::FEE_RATE_PER_KB);
        const uint64_t calculated_fee = utils::mul_div_u64_ceil(
            static_cast<uint64_t>(tx_size),
            rate,
            1000u
        );
        if (calculated_fee > static_cast<uint64_t>((std::numeric_limits<Amount>::max)())) {
            return 0;
        }
        const Amount size_fee = static_cast<Amount>(calculated_fee);
        const Amount fee_needed = std::max(fee_floor, size_fee);

        if (fee_needed == fee) {
            break;
        }
        fee = fee_needed;
    }

    return fee;
}

bool Wallet::create_transaction(
    const Address& to_address,
    Amount amount,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    core::Transaction& tx,
    std::span<const core::Transaction> pending
) {
    // Используем адрес источника для сдачи (по умолчанию)
    return create_transaction_with_change(
        to_address, amount, fee, Address(""), chain_state, tx, pending);
}

bool Wallet::create_transaction_with_change(
    const Address& to_address,
    Amount amount,
    Amount fee,
    const Address& change_address,
    std::shared_ptr<state::ChainState> chain_state,
    core::Transaction& tx,
    std::span<const core::Transaction> pending
) {
    if (!chain_state) {
        GEO_LOG_ERROR("wallet", "create_transaction_with_change: chain_state is null");
        return false;
    }
    if (!crypto::verify_address(to_address)) {
        return false;
    }
    if (!change_address.empty() && !crypto::verify_address(change_address)) {
        return false;
    }
    if (amount < static_cast<Amount>(consensus::params::DUST_LIMIT) || fee < 0) {
        return false;
    }

    Amount total_required = 0;
    if (!checked_add_amount(amount, fee, total_required)) {
        return false;
    }

    if (SyncDebugEnabled()) {
        GEO_LOG_DEBUG(
            "wallet",
            "create_transaction_with_change: to_address=" << to_address.str()
                << ", amount=" << amount
                << ", fee=" << fee
        );
    }

    // Выбираем UTXO
    std::map<Address, secure_bytes> used_keys;
    auto utxos = select_utxos(amount, fee, chain_state, &used_keys, pending);
    if (utxos.empty() || utxos.size() > consensus::params::MAX_TX_INPUTS) {
        GEO_LOG_ERROR("wallet", "create_transaction_with_change: No valid UTXO set selected");
        return false;
    }

    if (SyncDebugEnabled()) {
        GEO_LOG_DEBUG("wallet", "create_transaction_with_change: Selected " << utxos.size() << " UTXOs");
    }

    // Вычисляем общую сумму входов
    Amount total_input = 0;
    for (const auto& utxo : utxos) {
        if (!checked_accumulate_nonnegative(total_input, utxo.value)) {
            return false;
        }
    }
    if (total_input < total_required) {
        return false;
    }

    // Создаем транзакцию
    core::Transaction built;
    built.version = 2;
    built.type = core::TransactionType::STANDARD;
    built.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    built.lock_time = 0;

    // Добавляем входы
    for (const auto& utxo : utxos) {
        core::TxInput input;
        input.prev_tx_hash = utxo.tx_hash;
        input.vout = utxo.vout;
        built.inputs.push_back(input);
    }

    // Добавляем выход получателю
    core::TxOutput output_to;
    output_to.value = amount;
    output_to.address = to_address;
    built.outputs.push_back(output_to);

    // Добавляем сдачу если нужно; пылевая сдача поглощается комиссией
    Amount change = 0;
    if (!checked_sub_amount(total_input, total_required, change)) {
        return false;
    }
    Amount actual_fee = fee;
    bool has_change_output = false;
    Address final_change_address;
    if (change >= static_cast<Amount>(consensus::params::DUST_LIMIT)) {
        if (!change_address.empty()) {
            final_change_address = change_address;
        } else {
            final_change_address = utxos[0].address;
        }
        if (!crypto::verify_address(final_change_address)) {
            return false;
        }

        core::TxOutput output_change;
        output_change.value = change;
        output_change.address = final_change_address;
        built.outputs.push_back(output_change);
        has_change_output = true;
    } else if (change > 0) {
        if (!checked_add_amount(actual_fee, change, actual_fee)) {
            return false;
        }
        change = 0;
    }

    if (!within_max_tx_size(built)) {
        return false;
    }

    // Подписываем транзакцию (каждый вход ключом его владельца)
    std::vector<Address> input_addresses;
    input_addresses.reserve(utxos.size());
    for (const auto& utxo : utxos) {
        input_addresses.push_back(utxo.address);
    }
    if (!sign_transaction_with_inputs(built, input_addresses)) {
        return false;
    }
    compact_standard_witnesses_with_cache(built, chain_state);
    if (!within_max_tx_size(built)) {
        return false;
    }

    WalletTransaction wtx;
    wtx.tx = built;
    wtx.tx_hash = built.get_hash();
    if (has_change_output && has_key(final_change_address)) {
        wtx.change_outputs.push_back(1);
    }
    wtx.block_height = 0;  // Еще не в блоке
    wtx.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    const int64_t credit = get_credit(wtx);
    if (!checked_sub_amount(credit, total_input, wtx.amount)) {
        return false;
    }
    wtx.fee = static_cast<uint64_t>(actual_fee);
    wtx.is_coinbase = false;
    wtx.memo = "";

    tx = std::move(built);

    // Отмечаем адреса как использованные
    for (const auto& [address, key] : used_keys) {
        const_cast<Wallet*>(this)->mark_address_used(address);
    }

    // Добавляем транзакцию в историю кошелька
    const_cast<Wallet*>(this)->add_transaction(wtx);
    return true;
}

bool Wallet::create_multi_output_transaction(
    const std::vector<std::pair<Address, Amount>>& recipients,
    Amount fee_rate,
    const state::ChainState& chain_state,
    core::Transaction& tx,
    const std::vector<core::Transaction>& pending,
    const std::optional<Address>& change_address
) {
    if (recipients.empty() || recipients.size() > consensus::params::MAX_TX_OUTPUTS) {
        return false;
    }
    if (fee_rate < 0) {
        return false;
    }

    Amount total_recipient_amount = 0;
    for (const auto& [addr, amt] : recipients) {
        if (!crypto::verify_address(addr) ||
            amt < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
            return false;
        }
        if (!checked_accumulate_nonnegative(total_recipient_amount, amt)) {
            return false;
        }
    }

    Address final_change_address;
    if (change_address.has_value()) {
        if (change_address->empty() || !crypto::verify_address(*change_address)) {
            return false;
        }
        final_change_address = *change_address;
    } else {
        final_change_address = get_address();
        if (final_change_address.empty() || !crypto::verify_address(final_change_address)) {
            return false;
        }
    }

    if (is_locked()) {
        return false;
    }

    const auto spendable_addresses = get_spendable_addresses();
    if (spendable_addresses.empty()) {
        return false;
    }

    const Height current_height = chain_state.get_height();
    const PendingSpendIndex reserved(pending);
    std::set<std::pair<Hash256, uint32_t>> seen_outpoints;
    std::vector<state::UTXO> candidates;
    for (const auto& address : spendable_addresses) {
        for (const auto& utxo : chain_state.get_utxos_for_address(address)) {
            if (!utxo_is_spendable(utxo, current_height) ||
                reserved.contains(utxo.tx_hash, utxo.vout)) {
                continue;
            }
            if (seen_outpoints.emplace(utxo.tx_hash, utxo.vout).second) {
                candidates.push_back(utxo);
            }
        }
    }
    if (candidates.empty()) {
        return false;
    }

    std::sort(candidates.begin(), candidates.end(), [](const auto& a, const auto& b) {
        if (a.value != b.value) {
            return a.value > b.value;
        }
        if (a.tx_hash != b.tx_hash) {
            return a.tx_hash < b.tx_hash;
        }
        return a.vout < b.vout;
    });

    const uint64_t base_rate = static_cast<uint64_t>(consensus::params::FEE_RATE_PER_KB);
    const uint64_t effective_rate = fee_rate == 0
        ? base_rate
        : std::max<uint64_t>(static_cast<uint64_t>(fee_rate), base_rate);

    const auto fee_for_bytes = [effective_rate](size_t serialized_size, Amount& out_fee) -> bool {
        const uint64_t raw = utils::mul_div_u64_ceil(
            static_cast<uint64_t>(serialized_size),
            effective_rate,
            1000u
        );
        if (raw > static_cast<uint64_t>((std::numeric_limits<Amount>::max)())) {
            return false;
        }
        out_fee = std::max(consensus::params::MIN_TX_FEE, static_cast<Amount>(raw));
        return true;
    };

    Amount fee = consensus::params::MIN_TX_FEE;
    const uint64_t tx_timestamp = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );

    bool converged = false;
    core::Transaction final_tx;
    std::vector<state::UTXO> final_selected;
    Amount final_total_input = 0;
    Amount final_actual_fee = 0;
    bool final_has_change = false;
    uint32_t final_change_vout = 0;

    constexpr int kMaxFeeIterations = 8;
    for (int iter = 0; iter < kMaxFeeIterations; ++iter) {
        Amount total_required = 0;
        if (!checked_add_amount(total_recipient_amount, fee, total_required)) {
            return false;
        }

        std::vector<state::UTXO> selected;
        Amount total_input = 0;
        for (const auto& utxo : candidates) {
            if (!checked_accumulate_nonnegative(total_input, utxo.value)) {
                return false;
            }
            selected.push_back(utxo);
            if (selected.size() > consensus::params::MAX_TX_INPUTS) {
                return false;
            }
            if (total_input >= total_required) {
                break;
            }
        }
        if (selected.empty() || total_input < total_required) {
            return false;
        }

        Amount change = 0;
        if (!checked_sub_amount(total_input, total_required, change)) {
            return false;
        }

        Amount actual_fee = fee;
        bool has_change_output = false;
        uint32_t change_vout = 0;
        if (change >= static_cast<Amount>(consensus::params::DUST_LIMIT)) {
            if (recipients.size() + 1 > consensus::params::MAX_TX_OUTPUTS) {
                return false;
            }
            has_change_output = true;
            change_vout = static_cast<uint32_t>(recipients.size());
        } else if (change > 0) {
            if (!checked_add_amount(actual_fee, change, actual_fee)) {
                return false;
            }
            change = 0;
        }

        core::Transaction built;
        built.version = 2;
        built.type = core::TransactionType::STANDARD;
        built.timestamp = tx_timestamp;
        built.lock_time = 0;

        std::vector<Address> input_addresses;
        input_addresses.reserve(selected.size());
        built.inputs.reserve(selected.size());
        for (const auto& utxo : selected) {
            core::TxInput input;
            input.prev_tx_hash = utxo.tx_hash;
            input.vout = utxo.vout;
            built.inputs.push_back(input);
            input_addresses.push_back(utxo.address);
        }

        built.outputs.reserve(recipients.size() + (has_change_output ? 1u : 0u));
        for (const auto& [addr, amt] : recipients) {
            core::TxOutput out;
            out.value = amt;
            out.address = addr;
            built.outputs.push_back(std::move(out));
        }
        if (has_change_output) {
            core::TxOutput out_change;
            out_change.value = change;
            out_change.address = final_change_address;
            built.outputs.push_back(std::move(out_change));
        }

        if (!within_max_tx_size(built)) {
            return false;
        }

        if (!sign_transaction_with_inputs(built, input_addresses)) {
            return false;
        }
        compact_standard_witnesses_with_cache(built, &chain_state);

        size_t actual_size = 0;
        try {
            actual_size = built.serialize().size();
        } catch (...) {
            return false;
        }
        if (actual_size > consensus::params::MAX_TX_SIZE) {
            return false;
        }

        Amount required_fee = 0;
        if (!fee_for_bytes(actual_size, required_fee)) {
            return false;
        }

        if (actual_fee >= required_fee) {
            converged = true;
            final_tx = std::move(built);
            final_selected = std::move(selected);
            final_total_input = total_input;
            final_actual_fee = actual_fee;
            final_has_change = has_change_output;
            final_change_vout = change_vout;
            break;
        }

        Amount next_fee = required_fee;
        if (iter >= 1) {
            // Account for small per-signature Falcon-512 length variance on re-signing.
            const uint64_t pad_bytes = static_cast<uint64_t>(selected.size()) * 32u;
            const uint64_t pad_fee_u64 = utils::mul_div_u64_ceil(pad_bytes, effective_rate, 1000u);
            if (pad_fee_u64 > static_cast<uint64_t>((std::numeric_limits<Amount>::max)()) ||
                !checked_add_amount(next_fee, static_cast<Amount>(pad_fee_u64), next_fee)) {
                return false;
            }
        }
        fee = std::max(next_fee, fee + 1);
    }

    if (!converged) {
        return false;
    }

    WalletTransaction wtx;
    wtx.tx = final_tx;
    wtx.tx_hash = final_tx.get_hash();
    if (final_has_change && has_key(final_change_address)) {
        wtx.change_outputs.push_back(final_change_vout);
    }
    wtx.block_height = 0;
    wtx.timestamp = final_tx.timestamp;
    const int64_t credit = get_credit(wtx);
    if (!checked_sub_amount(credit, final_total_input, wtx.amount)) {
        return false;
    }
    wtx.fee = static_cast<uint64_t>(final_actual_fee);
    wtx.is_coinbase = false;
    wtx.memo = "";

    tx = std::move(final_tx);

    std::set<Address> used_addresses;
    for (const auto& utxo : final_selected) {
        used_addresses.insert(utxo.address);
    }
    for (const auto& addr : used_addresses) {
        mark_address_used(addr);
    }
    add_transaction(wtx);
    return true;
}

bool Wallet::move_funds(
    const Address& from_address,
    const Address& to_address,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    core::Transaction& tx,
    std::span<const core::Transaction> pending
) {
    if (!chain_state) {
        return false;
    }
    if (fee < 0 || !crypto::verify_address(from_address) || !crypto::verify_address(to_address)) {
        return false;
    }

    // Проверяем что from_address есть в кошельке
    if (!has_key(from_address)) {
        return false;
    }

    // Получаем все UTXO с from_address
    auto utxos = chain_state->get_utxos_for_address(from_address);
    if (utxos.empty()) {
        return false;
    }

    std::vector<state::UTXO> mature_utxos;
    const Height current_height = chain_state->get_height();
    const PendingSpendIndex reserved(pending);
    for (const auto& utxo : utxos) {
        if (!utxo_is_spendable(utxo, current_height) ||
            reserved.contains(utxo.tx_hash, utxo.vout)) {
            continue;
        }
        mature_utxos.push_back(utxo);
    }

    if (mature_utxos.empty() || mature_utxos.size() > consensus::params::MAX_TX_INPUTS) {
        return false;
    }

    // Вычисляем общую сумму
    Amount total_input = 0;
    for (const auto& utxo : mature_utxos) {
        if (!checked_accumulate_nonnegative(total_input, utxo.value)) {
            return false;
        }
    }

    // Проверяем что хватает на комиссию и выход не ниже dust limit
    if (total_input <= fee) {
        return false;
    }

    Amount amount_to_send = 0;
    if (!checked_sub_amount(total_input, fee, amount_to_send) ||
        amount_to_send < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
        return false;
    }

    // Создаем транзакцию
    core::Transaction built;
    built.version = 2;
    built.type = core::TransactionType::STANDARD;
    built.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    built.lock_time = 0;

    // Добавляем все входы
    for (const auto& utxo : mature_utxos) {
        core::TxInput input;
        input.prev_tx_hash = utxo.tx_hash;
        input.vout = utxo.vout;
        built.inputs.push_back(input);
    }

    // Один выход: все монеты на to_address
    core::TxOutput output;
    output.value = amount_to_send;
    output.address = to_address;
    built.outputs.push_back(output);

    if (!within_max_tx_size(built)) {
        return false;
    }

    // Получаем приватный ключ
    bytes private_key;
    utils::ScopedContainerCleanser private_key_cleanser(private_key);
    if (!get_private_key(from_address, private_key)) {
        return false;
    }

    // Подписываем транзакцию
    std::map<Address, secure_bytes> used_keys;
    used_keys[from_address].assign(private_key.begin(), private_key.end());

    if (!sign_transaction(built, used_keys)) {
        return false;
    }
    compact_standard_witnesses_with_cache(built, chain_state);
    if (!within_max_tx_size(built)) {
        return false;
    }

    tx = std::move(built);

    // Отмечаем адрес как использованный
    const_cast<Wallet*>(this)->mark_address_used(from_address);
    return true;
}

std::vector<state::UTXO> Wallet::select_utxos(
    Amount amount,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    std::map<Address, secure_bytes>* used_keys,
    std::span<const core::Transaction> pending
) const {
    if (!chain_state || amount < 0 || fee < 0) {
        return {};
    }

    // Prefer spending from a single address when possible; fall back to
    // aggregating spendable UTXOs across multiple wallet addresses.
    // Snapshot addresses under the wallet lock; never retain a keys_ iterator
    // across a chainstate call. Fee estimation does not need private keys.
    const auto spendable_addresses = get_spendable_addresses();
    for (const auto& address : spendable_addresses) {
        bytes private_key;
        utils::ScopedContainerCleanser private_key_cleanser(private_key);
        auto selected = select_utxos_for_address(
            address, amount, fee, chain_state, used_keys ? &private_key : nullptr, pending);
        if (!selected.empty()) {
            if (used_keys) {
                (*used_keys)[address].assign(private_key.begin(), private_key.end());
            }
            return selected;
        }
    }

    if (spendable_addresses.size() < 2) {
        return {};
    }

    Amount needed = 0;
    if (!checked_add_amount(amount, fee, needed)) {
        return {};
    }

    const Height current_height = chain_state->get_height();
    const PendingSpendIndex reserved(pending);
    std::set<std::pair<Hash256, uint32_t>> seen_outpoints;
    std::vector<state::UTXO> mature_utxos;
    for (const auto& address : spendable_addresses) {
        for (const auto& utxo : chain_state->get_utxos_for_address(address)) {
            if (!utxo_is_spendable(utxo, current_height) ||
                reserved.contains(utxo.tx_hash, utxo.vout)) {
                continue;
            }
            if (seen_outpoints.emplace(utxo.tx_hash, utxo.vout).second) {
                mature_utxos.push_back(utxo);
            }
        }
    }

    std::sort(mature_utxos.begin(), mature_utxos.end(), [](const auto& a, const auto& b) {
        return a.value > b.value;
    });

    std::vector<state::UTXO> selected;
    Amount total = 0;
    for (const auto& utxo : mature_utxos) {
        if (!checked_accumulate_nonnegative(total, utxo.value)) {
            return {};
        }
        selected.push_back(utxo);
        if (selected.size() > consensus::params::MAX_TX_INPUTS) {
            return {};
        }
        if (total >= needed) {
            if (used_keys) {
                std::map<Address, secure_bytes> resolved_keys;
                for (const auto& s : selected) {
                    if (resolved_keys.find(s.address) != resolved_keys.end()) {
                        continue;
                    }
                    bytes private_key;
                    utils::ScopedContainerCleanser private_key_cleanser(private_key);
                    if (!get_private_key(s.address, private_key)) {
                        return {};
                    }
                    resolved_keys[s.address].assign(private_key.begin(), private_key.end());
                }
                for (auto& [addr, key] : resolved_keys) {
                    (*used_keys)[addr] = std::move(key);
                }
            }
            return selected;
        }
    }

    return {};
}

std::vector<state::UTXO> Wallet::select_utxos_for_address(
    const Address& address,
    Amount amount,
    Amount fee,
    std::shared_ptr<state::ChainState> chain_state,
    bytes* private_key,
    std::span<const core::Transaction> pending
) const {
    if (private_key) {
        utils::cleanse_container(*private_key);
    }
    if (!chain_state || address.empty() || amount < 0 || fee < 0) {
        return {};
    }

    Amount needed = 0;
    if (!checked_add_amount(amount, fee, needed)) {
        return {};
    }

    if (!has_key(address)) {
        return {};
    }

    auto utxos = chain_state->get_utxos_for_address(address);

    std::vector<state::UTXO> mature_utxos;
    const Height current_height = chain_state->get_height();
    const PendingSpendIndex reserved(pending);
    for (const auto& utxo : utxos) {
        if (!utxo_is_spendable(utxo, current_height) ||
            reserved.contains(utxo.tx_hash, utxo.vout)) {
            continue;
        }
        mature_utxos.push_back(utxo);
    }

    std::sort(mature_utxos.begin(), mature_utxos.end(), [](const auto& a, const auto& b) {
        return a.value > b.value;
    });

    std::vector<state::UTXO> selected;
    Amount total = 0;
    for (const auto& utxo : mature_utxos) {
        if (!checked_accumulate_nonnegative(total, utxo.value)) {
            return {};
        }
        selected.push_back(utxo);

        if (total >= needed) {
            // The wallet may have been reset while selecting UTXOs. Copy the
            // selected key under its lock, or fail if it no longer exists.
            if (private_key && !get_private_key(address, *private_key)) {
                return {};
            }
            return selected;
        }
    }

    return {};
}

bool Wallet::sign_transaction_with_inputs(
    core::Transaction& tx,
    const std::vector<Address>& input_addresses
) {
    if (tx.inputs.empty() || input_addresses.size() != tx.inputs.size()) {
        return false;
    }

    std::map<Address, std::shared_ptr<const crypto::falcon512::ExpandedKeyPair>> keypairs;
    for (const auto& address : input_addresses) {
        if (address.empty()) {
            return false;
        }
        if (keypairs.find(address) != keypairs.end()) {
            continue;
        }
        auto kp = get_expanded_keypair(address);
        if (!kp || !kp->valid()) {
            return false;
        }
        keypairs.emplace(address, std::move(kp));
    }

    tx.witnesses.clear();
    tx.witnesses.resize(tx.inputs.size());
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        const auto& kp = keypairs.at(input_addresses[i]);
        if (!tx.try_sign_input(i, *kp)) {
            tx.witnesses.clear();
            return false;
        }
    }

    if (tx.witnesses.size() != tx.inputs.size()) {
        return false;
    }
    for (const auto& w : tx.witnesses) {
        if (w.signature.empty() || w.public_key.empty()) {
            return false;
        }
    }
    return true;
}

bool Wallet::sign_transaction(
    core::Transaction& tx,
    const std::map<Address, secure_bytes>& keys
) {
    // Транзакция подписывается ЦЕЛИКОМ одним приватным ключом
    // Все входы должны принадлежать одному владельцу

    if (keys.empty() || tx.inputs.empty()) {
        return false;
    }

    const auto witnesses_populated = [&tx]() {
        if (tx.witnesses.size() != tx.inputs.size()) {
            return false;
        }
        for (const auto& w : tx.witnesses) {
            if (w.signature.empty() || w.public_key.empty()) {
                return false;
            }
        }
        return true;
    };

    tx.witnesses.clear();

    // Используем кэшированную расширенную пару ключей кошелька, если она доступна,
    // чтобы не запускать PQCLEAN_FALCON512_CLEAN_keygen на каждой транзакции.
    const Address& signer_address = keys.begin()->first;
    if (auto cached = get_expanded_keypair(signer_address)) {
        tx.sign(*cached);
        return witnesses_populated();
    }

    // Берем первый приватный ключ (все входы от одного владельца)
    if (keys.begin()->second.size() != 32) {
        return false;
    }
    bytes private_key(keys.begin()->second.begin(), keys.begin()->second.end());
    utils::ScopedContainerCleanser private_key_cleanser(private_key);

    // Подписываем транзакцию через Falcon-512
    tx.sign(private_key);

    return witnesses_populated();
}

} // namespace geocoin::wallet
