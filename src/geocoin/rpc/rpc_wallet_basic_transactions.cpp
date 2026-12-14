#include "geocoin/rpc/rpc_amount.hpp"
#include "geocoin/rpc/rpc_wallet_helpers.hpp"
#include "geocoin/rpc/rpc_params.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/utils/secure_memory.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <utility>
#include <vector>

namespace geocoin::rpc {

void RPCServer::register_wallet_basic_transaction_methods() {

    // sendtoaddress - Отправить сумму на указанный адрес
    register_method({
        .name = "getfeerate",
        .method = [this](const json& params) -> json {
            uint64_t recommended = compute_recommended_fee_rate_per_kb(mempool_.get());
            json result;
            const uint64_t base_rate =
                static_cast<uint64_t>(consensus::params::FEE_RATE_PER_KB);
            result["recommended_fee_rate_per_kb"] = recommended;
            result["recommended_fee_rate_per_byte"] = recommended / 1000.0;
            result["base_fee_rate_per_kb"] = base_rate;
            result["min_tx_fee"] = consensus::params::MIN_TX_FEE;
            result["recommended_fee_rate_per_kb_angles"] = recommended;
            result["recommended_fee_rate_per_kb_gc"] =
                recommended / static_cast<double>(COIN);
            result["base_fee_rate_per_kb_angles"] = base_rate;
            result["base_fee_rate_per_kb_gc"] =
                base_rate / static_cast<double>(COIN);
            result["min_tx_fee_angles"] = consensus::params::MIN_TX_FEE;
            result["min_tx_fee_gc"] =
                consensus::params::MIN_TX_FEE / static_cast<double>(COIN);
            result["congestion_multiplier"] = base_rate > 0 ? recommended / base_rate : 1;
            result["max_congestion_multiplier"] =
                network::fee_policy::MAX_CONGESTION_MULTIPLIER;
            result["fee_rate_unit"] = "angles_per_kb";
            result["fee_amount_unit"] = "angles";

            if (mempool_) {
                auto stats = mempool_->get_stats();
                result["mempool_bytes"] = stats.total_size;
                result["mempool_max_bytes"] = mempool_->max_size_limit();
                result["mempool_txs"] = stats.tx_count;
                result["mempool_avg_fee_per_byte"] = stats.avg_fee_per_byte;
                result["mempool_max_fee_per_byte"] = stats.max_fee_per_byte;
            } else {
                result["mempool_bytes"] = 0;
                result["mempool_max_bytes"] = 0;
                result["mempool_txs"] = 0;
                result["mempool_avg_fee_per_byte"] = 0;
                result["mempool_max_fee_per_byte"] = 0;
            }
            return result;
        },
        .category = "mempool",
        .help = "getfeerate\n\nВозвращает ограниченную динамическую ставку комиссии. Поля без суффикса _gc выражены в angles.\n\nРезультат:\n{\n  \"recommended_fee_rate_per_kb\": n,\n  \"recommended_fee_rate_per_kb_gc\": x.xxx,\n  \"base_fee_rate_per_kb\": n,\n  \"min_tx_fee\": n,\n  \"min_tx_fee_gc\": x.xxx,\n  \"congestion_multiplier\": n,\n  \"max_congestion_multiplier\": 16,\n  \"mempool_bytes\": n,\n  \"mempool_max_bytes\": n,\n  \"mempool_txs\": n\n}\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::READONLY
    });

    // sendtoaddress - Отправить сумму на указанный адрес
    register_method({
        .name = "sendtoaddress",
        .method = [this](const json& params) -> json {
            const auto wallet_ptr = require_wallet_ptr();
            auto& wallet = *wallet_ptr;
            auto& chain_state = require_chain_state();

            require_min_params(params, 2, "Отсутствуют обязательные параметры: address и amount");

            std::string to_address_str = params[0].get<std::string>();

            Address to_address(to_address_str);
            if (!crypto::verify_address(to_address)) {
                throw RPCException(RPC_INVALID_ADDRESS_OR_KEY, "Неверный адрес получателя");
            }
            Amount amount = rpc_coins_to_positive_amount(params[1], "Неверная сумма");

            if (SyncDebugEnabled()) {
                GEO_LOG_DEBUG("rpc", "sendtoaddress: to_address=" << to_address_str);
                GEO_LOG_DEBUG("rpc", "sendtoaddress: amount(angles)=" << amount);
            }

            if (amount <= 0) {
                throw RPCException(RPC_INVALID_PARAMETER, "Неверная сумма");
            }
            // Consensus rejects outputs below the dust limit; fail before burning
            // PBKDF2 rounds or building a transaction that cannot relay.
            if (amount < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
                throw RPCException(RPC_INVALID_PARAMETER, "Сумма меньше порога dust");
            }

            constexpr Amount kMaxSafeRpcFee = 10 * COIN;
            const bool has_requested_fee = has_param(params, 2);
            Amount requested_fee = 0;
            if (has_requested_fee) {
                requested_fee = rpc_coins_to_positive_amount(params[2], "Неверная комиссия");
                if (requested_fee > kMaxSafeRpcFee) {
                    throw RPCException(
                        RPC_INVALID_PARAMETER,
                        "Комиссия превышает безопасный лимит (10 GC); проверьте единицы измерения (GC, не angles)"
                    );
                }
            }

            std::string password = optional_param<std::string>(params, 3, "");
            utils::ScopedContainerCleanser<std::string> passwordCleanser(password);
            std::lock_guard<std::mutex> lifecycle_lock(wallet_lifecycle_mutex_);
            const auto vault_access = require_wallet_password(
                wallet,
                password,
                "Кошелек защищен паролем: укажите password четвертым аргументом"
            );

            std::shared_ptr<state::ChainState> chain_state_ptr(&chain_state, [](state::ChainState*){});
            // Outputs already spent by pending mempool transactions must not
            // be selected again, or the new send conflicts with the earlier one.
            const auto pending = pending_mempool_transactions(mempool_.get());

            Amount fee = consensus::params::MIN_TX_FEE;
            if (has_requested_fee) {
                // Estimate with the requested fee as the floor: it may need more
                // inputs than the minimum fee would, and so a larger size fee.
                const Amount required_fee =
                    wallet.estimate_required_fee(amount, chain_state_ptr, pending, requested_fee);
                if (required_fee <= 0) {
                    throw RPCException(RPC_WALLET_ERROR, "Не удалось рассчитать минимальную комиссию");
                }
                fee = std::max(requested_fee, required_fee);
            } else {
                fee = compute_dynamic_wallet_fee(&wallet, chain_state_ptr, amount, mempool_.get(), pending);
            }

            if (SyncDebugEnabled()) {
                GEO_LOG_DEBUG("rpc", "sendtoaddress: fee=" << fee);
            }

            core::Transaction tx;

            try {
                if (!wallet.create_transaction(to_address, amount, fee, chain_state_ptr, tx, pending)) {
                    throw RPCException(RPC_WALLET_ERROR, "Не удалось создать транзакцию");
                }
            } catch (const RPCException&) {
                throw;
            } catch (const std::exception& e) {
                GEO_LOG_ERROR(
                    "rpc",
                    "wallet transaction creation failed: " << sanitize_for_log(e.what())
                );
                throw RPCException(RPC_WALLET_ERROR, "Не удалось создать транзакцию");
            }

            return submit_wallet_transaction_to_mempool(
                wallet,
                tx,
                chain_state_,
                "sendtoaddress",
                false,
                false,
                chain_mutations_
            );
        },
        .category = "wallet",
        .help = "sendtoaddress \"address\" amount ( fee password )\n\nОтправить сумму на указанный адрес.\n\nАргументы:\n1. \"address\"    (string, required) Адрес geocoin получателя\n2. amount        (numeric, required) Сумма в GC для отправки\n3. fee           (numeric, optional) Комиссия в GC. Если не указана, используется динамический расчет.\n4. \"password\"   (string, optional) Пароль кошелька (обязателен для зашифрованного кошелька)\n\nРезультат:\n\"txid\"    (string) ID транзакции\n",
        .requires_wallet = true,
        .param_names = {"address", "amount", "fee", "password"},
        .mutates = true,
        .side_effects = "creates a wallet transaction and submits it to the local mempool"
    });

    // sendmany - Отправить batch-выплаты на несколько адресов одной транзакцией
    register_method({
        .name = "sendmany",
        .method = [this](const json& params) -> json {
            const auto wallet_ptr = require_wallet_ptr();
            auto& wallet = *wallet_ptr;
            auto& chain_state = require_chain_state();

            require_min_params(params, 1, "Отсутствует обязательный параметр: amounts");

            const json* amounts_json = nullptr;
            std::string password;
            utils::ScopedContainerCleanser<std::string> passwordCleanser(password);
            std::optional<Address> change_address;

            const bool wrapped_object_form =
                params.size() == 1 &&
                params[0].is_object() &&
                (params[0].contains("amounts") ||
                 params[0].contains("password") ||
                 params[0].contains("change_address"));

            if (wrapped_object_form) {
                require_only_fields(
                    params[0],
                    {"amounts", "password", "change_address"},
                    "Неизвестное поле в sendmany: "
                );
                amounts_json = &required_object_field(
                    params[0],
                    "amounts",
                    "Поле amounts должно быть объектом {\"address\": amount}"
                );
                password = optional_object_password(params[0]);
                if (params[0].contains("change_address") && !params[0]["change_address"].is_null()) {
                    if (!params[0]["change_address"].is_string()) {
                        throw RPCException(RPC_INVALID_PARAMETER, "change_address должен быть строкой");
                    }
                    Address addr(params[0]["change_address"].get<std::string>());
                    if (!crypto::verify_address(addr)) {
                        throw RPCException(RPC_INVALID_ADDRESS_OR_KEY, "Неверный адрес сдачи");
                    }
                    change_address = std::move(addr);
                }
            } else {
                amounts_json = &required_object_param(
                    params,
                    0,
                    "Параметр amounts должен быть объектом {\"address\": amount}",
                    RPC_INVALID_PARAMETER
                );
                if (has_param(params, 1)) {
                    if (!params[1].is_string()) {
                        throw RPCException(RPC_INVALID_PARAMETER, "password должен быть строкой");
                    }
                    password = params[1].get<std::string>();
                }
                if (has_param(params, 2)) {
                    if (!params[2].is_string()) {
                        throw RPCException(RPC_INVALID_PARAMETER, "change_address должен быть строкой");
                    }
                    Address addr(params[2].get<std::string>());
                    if (!crypto::verify_address(addr)) {
                        throw RPCException(RPC_INVALID_ADDRESS_OR_KEY, "Неверный адрес сдачи");
                    }
                    change_address = std::move(addr);
                }
            }

            if (amounts_json->empty()) {
                throw RPCException(RPC_INVALID_PARAMETER, "amounts не может быть пустым");
            }
            if (amounts_json->size() > consensus::params::MAX_TX_OUTPUTS) {
                throw RPCException(
                    RPC_INVALID_PARAMETER,
                    "Количество получателей превышает consensus limit MAX_TX_OUTPUTS"
                );
            }

            std::vector<std::pair<Address, Amount>> recipients;
            recipients.reserve(amounts_json->size());
            Amount total_send = 0;
            for (const auto& [addr_str, value] : amounts_json->items()) {
                Address to_address(addr_str);
                if (!crypto::verify_address(to_address)) {
                    throw RPCException(RPC_INVALID_ADDRESS_OR_KEY, "Неверный адрес получателя");
                }
                const Amount amount = rpc_coins_to_positive_amount(value, "Неверная сумма");
                if (amount < static_cast<Amount>(consensus::params::DUST_LIMIT)) {
                    throw RPCException(RPC_INVALID_PARAMETER, "Сумма меньше порога dust");
                }
                total_send = checked_add_amount_or_throw(
                    total_send,
                    amount,
                    "Переполнение общей суммы отправки"
                );
                recipients.emplace_back(std::move(to_address), amount);
            }

            std::lock_guard<std::mutex> lifecycle_lock(wallet_lifecycle_mutex_);
            const auto vault_access = require_wallet_password(
                wallet,
                password,
                "Кошелек защищен паролем: укажите password"
            );

            const auto pending = pending_mempool_transactions(mempool_.get());
            const uint64_t recommended_rate_u64 = compute_recommended_fee_rate_per_kb(mempool_.get());
            const Amount fee_rate =
                recommended_rate_u64 > static_cast<uint64_t>((std::numeric_limits<Amount>::max)())
                    ? (std::numeric_limits<Amount>::max)()
                    : static_cast<Amount>(recommended_rate_u64);

            core::Transaction tx;
            try {
                if (!wallet.create_multi_output_transaction(
                        recipients,
                        fee_rate,
                        chain_state,
                        tx,
                        pending,
                        change_address
                    )) {
                    throw RPCException(RPC_WALLET_ERROR, "Не удалось создать транзакцию");
                }
            } catch (const RPCException&) {
                throw;
            } catch (const std::exception& e) {
                GEO_LOG_ERROR(
                    "rpc",
                    "wallet sendmany transaction creation failed: " << sanitize_for_log(e.what())
                );
                throw RPCException(RPC_WALLET_ERROR, "Не удалось создать транзакцию");
            }

            return submit_wallet_transaction_to_mempool(
                wallet,
                tx,
                chain_state_,
                "sendmany",
                false,
                false,
                chain_mutations_
            );
        },
        .category = "wallet",
        .help = "sendmany {\"address\":amount,...} ( \"password\" \"change_address\" )\n"
                "sendmany {\"amounts\":{\"address\":amount,...},\"password\":\"...\",\"change_address\":\"...\"}\n\n"
                "Отправить batch-выплаты на несколько адресов одной транзакцией (поддерживает входы с нескольких адресов кошелька).\n\n"
                "Результат:\n\"txid\"    (string) ID транзакции\n",
        .requires_wallet = true,
        .required_role = RPCAuthRole::ADMIN,
        .param_names = {"amounts", "password", "change_address"},
        .mutates = true,
        .capabilities = {"wallet"},
        .side_effects = "creates a multi-output wallet transaction and submits it to the local mempool"
    });

    // sendrawtransaction - Отправить сырую транзакцию в сеть
    register_method({
        .name = "sendrawtransaction",
        .method = [this](const json& params) -> json {
            const std::string hex_str = required_param(
                params,
                0,
                "Требуется hex-строка транзакции"
            ).get<std::string>();
            const core::Transaction tx = deserialize_transaction_hex_or_throw(
                hex_str,
                "Неверная hex-строка транзакции",
                "tx_hex"
            );
            return submit_transaction_to_mempool(
                tx,
                chain_state_,
                "",
                requires_basic_signature_verification(tx.type),
                false,
                chain_mutations_
            );
        },
        .category = "mempool",
        .help = "sendrawtransaction \"hexstring\"\n\nОтправить сырую транзакцию в сеть.\n\nАргументы:\n1. \"hexstring\"    (string, required) Hex-строка транзакции\n\nРезультат:\n\"txid\"    (string) ID транзакции\n",
        .requires_wallet = false,
        .param_names = {"hexstring"},
        .mutates = true,
        .side_effects = "submits a transaction to the local mempool"
    });

    // verifyrawtransaction - Проверить сырую транзакцию (без добавления в mempool)
    register_method({
        .name = "verifyrawtransaction",
        .method = [this](const json& params) -> json {
            auto& chain_state = require_chain_state();
            auto& mempool = require_mempool();

            const std::string hex_str = required_param(
                params,
                0,
                "Требуется hex-строка транзакции"
            ).get<std::string>();
            core::Transaction tx = deserialize_transaction_hex_or_throw(
                hex_str,
                "Неверная hex-строка транзакции",
                "tx_hex"
            );

            return raw_transaction_preflight_to_json(
                validate_raw_transaction_for_mempool(tx, chain_state, mempool)
            );
        },
        .category = "mempool",
        .help = "verifyrawtransaction \"hexstring\"\n\nПроверить сырую транзакцию (deserialize/verify/validate/contextual_check) без добавления в mempool.\n\nАргументы:\n1. \"hexstring\"    (string, required) Hex-строка транзакции\n\nРезультат:\n{\n  \"txid\": \"...\",\n  \"type\": n,\n  \"verified\": true|false,\n  \"valid\": true|false,\n  \"contextual\": true|false,\n  \"reject_reason\": \"...\"\n}\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::READONLY,
        .param_names = {"hexstring"}
    });

}

} // namespace geocoin::rpc
