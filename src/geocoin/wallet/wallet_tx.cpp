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
#include <sstream>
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

    // Подписываем транзакцию
    if (!sign_transaction(built, used_keys)) {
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
    if (!chain_state) {
        return {};
    }

    // ВАЖНО: Все входы должны быть от ОДНОГО адреса!
    // Пробуем каждый адрес по отдельности
    // Snapshot addresses under the wallet lock; never retain a keys_ iterator
    // across a chainstate call. Fee estimation does not need private keys.
    for (const auto& address : get_spendable_addresses()) {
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

    // Не нашли достаточно средств ни на одном адресе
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
