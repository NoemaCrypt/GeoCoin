#include "geocoin/rpc/rpc_server.hpp"
#include "rpc_mining_helpers.hpp"
#include "rpc_geography.hpp"

#include "geocoin/rpc/rpc_encoding.hpp"
#include "geocoin/rpc/rpc_params.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/core/block.hpp"
#include "geocoin/core/blockchain.hpp"
#include "geocoin/network/mempool.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/proof_of_work.hpp"
#include "geocoin/consensus/validation.hpp"
#include <algorithm>
#include <chrono>
#include <limits>
#include <optional>
#include <string>
#include <utility>

namespace geocoin::rpc {
namespace {

std::string make_gbt_longpoll_id(const Hash256& tip_hash, uint64_t mempool_seq) {
    return hash256_to_hex_string(tip_hash) + ":" + std::to_string(mempool_seq);
}

uint64_t current_unix_time_seconds() {
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    return secs > 0 ? static_cast<uint64_t>(secs) : 0ULL;
}

} // namespace

void RPCServer::register_mining_template_methods() {
    register_method({
        .name = "getblocktemplate",
        .method = [this](const json& params) -> json {
            auto& blockchain = require_blockchain();
            auto& chain_state = require_chain_state();
            auto& mempool = require_mempool();

            auto enforce_mining_readiness = [&]() {
                if (node_services_.info) {
                    const auto status = node_services_.info->get_status();
                    if (status.mining_blocked_by_sync || !status.initial_sync_complete) {
                        std::string reason = status.mining_block_reason;
                        if (reason.empty()) {
                            reason = "node is still syncing";
                        }
                        throw RPCException(
                            RPC_CLIENT_IN_INITIAL_DOWNLOAD,
                            "Mining is blocked until sync completes: " + reason
                        );
                    }

                    const auto cfg = node_services_.info->get_config();
                    const bool networked =
                        !cfg.allow_offline_mining &&
                        !consensus::Params().fixed_difficulty() &&
                        (cfg.enable_auto_connect || !cfg.connect_nodes.empty());
                    if (networked) {
                        if (status.authenticated_peers == 0) {
                            throw RPCException(
                                RPC_CLIENT_NOT_CONNECTED,
                                "GeoCoin is not connected to any authenticated peers"
                            );
                        }
                        bool tip_stale = false;
                        const auto tip_snapshot = blockchain.get_active_tip_snapshot();
                        if (!tip_snapshot.index) {
                            tip_stale = true;
                        } else {
                            constexpr int64_t kMaxTipAgeSeconds = 24 * 60 * 60;
                            const int64_t now_seconds = std::chrono::duration_cast<std::chrono::seconds>(
                                std::chrono::system_clock::now().time_since_epoch()
                            ).count();
                            if (now_seconds > kMaxTipAgeSeconds &&
                                static_cast<uint64_t>(tip_snapshot.index->get_block_time()) <
                                    static_cast<uint64_t>(now_seconds - kMaxTipAgeSeconds)) {
                                tip_stale = true;
                            }
                        }
                        if (node_services_.info->is_initial_block_download() || tip_stale) {
                            throw RPCException(
                                RPC_CLIENT_IN_INITIAL_DOWNLOAD,
                                "GeoCoin is downloading blocks or chain tip is stale"
                            );
                        }
                    }
                }
            };

            enforce_mining_readiness();

            Address mining_address;
            std::optional<Timestamp> requested_timestamp;
            std::optional<std::string> requested_longpollid;
            if (has_param(params, 0)) {
                if (params[0].is_object()) {
                    require_only_fields(params[0], {"address", "mining_address", "timestamp", "longpollid"});
                    if (params[0].contains("address") && params[0].contains("mining_address")) {
                        throw RPCException(RPC_INVALID_PARAMETER, "Supply one mining address field");
                    }
                    std::string addr = params[0].value("address", params[0].value("mining_address", ""));
                    if (!addr.empty()) {
                        mining_address = addr;
                    }
                    if (params[0].contains("timestamp")) {
                        const auto& timestamp = params[0]["timestamp"];
                        if (!timestamp.is_number_unsigned()) {
                            throw RPCException(
                                RPC_INVALID_PARAMETER,
                                "timestamp must be an unsigned Unix timestamp"
                            );
                        }
                        const uint64_t value = timestamp.get<uint64_t>();
                        if (value > std::numeric_limits<uint32_t>::max()) {
                            throw RPCException(RPC_INVALID_PARAMETER, "timestamp exceeds uint32 range");
                        }
                        requested_timestamp = value;
                    }
                    if (params[0].contains("longpollid")) {
                        const auto& lp = params[0]["longpollid"];
                        if (!lp.is_string()) {
                            throw RPCException(RPC_INVALID_PARAMETER, "longpollid must be a string");
                        }
                        std::string lp_value = lp.get<std::string>();
                        if (lp_value.size() > 128) {
                            throw RPCException(RPC_INVALID_PARAMETER, "longpollid exceeds maximum length");
                        }
                        requested_longpollid = std::move(lp_value);
                    }
                } else if (params[0].is_string()) {
                    mining_address = params[0].get<std::string>();
                } else {
                    throw RPCException(RPC_INVALID_PARAMETER, "request must be an object or address string");
                }
            }

            if (mining_address.empty()) {
                // MINER must not learn or spend to the node wallet address.
                throw RPCException(RPC_INVALID_PARAMS, "Укажите адрес майнинга (param.address)");
            }

            if (!crypto::verify_address(mining_address)) {
                throw RPCException(RPC_INVALID_ADDRESS_OR_KEY, "Invalid mining address");
            }

            if (requested_longpollid.has_value() && !requested_longpollid->empty()) {
                const Hash256 initial_tip = blockchain.get_active_tip_snapshot().hash;
                const uint64_t initial_seq = mempool.mutation_sequence();
                if (*requested_longpollid == make_gbt_longpoll_id(initial_tip, initial_seq)) {
                    bool acquired_slot = false;
                    bool stopping_before_wait = false;
                    uint32_t timeout_ms = 15000;
                    uint64_t seen_epoch = 0;
                    {
                        std::lock_guard<std::mutex> lp_lock(longpoll_mutex_);
                        if (longpoll_stopping_) {
                            stopping_before_wait = true;
                        } else if (active_longpoll_waiters_ < kMaxConcurrentLongpollWaiters) {
                            ++active_longpoll_waiters_;
                            acquired_slot = true;
                            timeout_ms = longpoll_timeout_ms_;
                            seen_epoch = longpoll_notify_epoch_;
                        }
                    }
                    if (stopping_before_wait) {
                        throw RPCException(RPC_IN_WARMUP, "RPC server is stopping");
                    }
                    if (acquired_slot) {
                        bool aborted_by_stop = false;
                        {
                            struct WaiterSlotGuard {
                                std::mutex& mutex;
                                size_t& waiters;
                                ~WaiterSlotGuard() {
                                    std::lock_guard<std::mutex> lock(mutex);
                                    if (waiters > 0) {
                                        --waiters;
                                    }
                                }
                            } waiter_guard{longpoll_mutex_, active_longpoll_waiters_};

                            const auto deadline =
                                std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
                            constexpr auto kLongpollSlice = std::chrono::milliseconds(25);
                            std::unique_lock<std::mutex> lp_lock(longpoll_mutex_);
                            while (!longpoll_stopping_) {
                                lp_lock.unlock();
                                const Hash256 current_tip = blockchain.get_active_tip_snapshot().hash;
                                const uint64_t current_seq = mempool.mutation_sequence();
                                lp_lock.lock();
                                if (current_tip != initial_tip || current_seq != initial_seq || longpoll_stopping_) {
                                    break;
                                }
                                const auto now_tp = std::chrono::steady_clock::now();
                                if (now_tp >= deadline) {
                                    break;
                                }
                                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    deadline - now_tp
                                );
                                const auto slice = std::min<std::chrono::milliseconds>(remaining, kLongpollSlice);
                                longpoll_cv_.wait_for(lp_lock, slice, [&]() {
                                    return longpoll_stopping_ || longpoll_notify_epoch_ != seen_epoch;
                                });
                                seen_epoch = longpoll_notify_epoch_;
                            }
                            aborted_by_stop = longpoll_stopping_;
                        }
                        if (aborted_by_stop) {
                            throw RPCException(RPC_IN_WARMUP, "RPC server is stopping");
                        }
                        enforce_mining_readiness();
                    }
                }
            }

            if (requested_timestamp.has_value()) {
                consensus::ValidationState timestamp_state;
                const auto tip_snapshot = blockchain.get_active_tip_snapshot();
                if (!consensus::check_timestamp(*requested_timestamp, timestamp_state) ||
                    !consensus::check_timestamp_against_prev(
                        *requested_timestamp,
                        tip_snapshot.index,
                        timestamp_state
                    )) {
                    throw RPCException(
                        RPC_INVALID_PARAMETER,
                        "invalid block template timestamp: " + timestamp_state.get_reject_reason()
                    );
                }
            }

            const std::string address_key = mining_address.str();
            const Hash256 pre_tip_hash = blockchain.get_active_tip_snapshot().hash;
            const uint64_t pre_mempool_seq = mempool.mutation_sequence();
            const uint64_t pre_wall_sec = current_unix_time_seconds();

            if (!requested_timestamp.has_value() &&
                (!node_services_.info || node_services_.info->is_mempool_synced_to_tip(pre_tip_hash))) {
                std::lock_guard<std::mutex> cache_lock(gbt_cache_mutex_);
                for (const auto& entry : gbt_cache_) {
                    if (entry.tip_hash == pre_tip_hash &&
                        entry.mempool_seq == pre_mempool_seq &&
                        entry.wall_time_sec == pre_wall_sec &&
                        entry.mining_address == address_key) {
                        gbt_cache_hits_.fetch_add(1, std::memory_order_relaxed);
                        return entry.response;
                    }
                }
            }
            gbt_cache_misses_.fetch_add(1, std::memory_order_relaxed);

            const BuiltBlockTemplate built = build_block_template_detailed(
                &blockchain,
                &chain_state,
                &mempool,
                mining_address,
                requested_timestamp,
                node_services_.info.get()
            );
            const core::Block& block = built.block;
            const Hash256 block_hash = block.get_hash();
            const uint64_t post_mempool_seq = mempool.mutation_sequence();
            const Hash256 template_tip_hash = block.header.prev_block_hash;
            const auto target = consensus::ProofOfWork::bits_to_target(block.header.bits);
            const Height template_height = built.height;
            const bool foundation_required =
                consensus::is_foundation_reward_active(template_height) &&
                !consensus::is_foundation_reward_redirected_to_pool(template_height);
            const auto& coinbase = block.transactions.front();
            const Amount foundation_value =
                (foundation_required && coinbase.outputs.size() >= 2) ? coinbase.outputs[1].value : 0;

            json result;
            result["capabilities"] = json::array();
            result["mutable"] = json::array();
            result["version"] = block.header.version;
            result["previousblockhash"] = hash256_to_hex_string(block.header.prev_block_hash);
            result["height"] = template_height;
            result["geopow"] = geopow_rules_to_json(template_height);
            result["bits"] = block.header.bits;
            result["target"] = uint256_to_hex_string(target);
            result["curtime"] = block.header.timestamp;
            result["mintime"] = block.header.timestamp;
            result["maxtime"] = built.maxtime;
            result["nonce"] = block.header.nonce;
            result["geo_tag"] = block.header.geo_tag;
            result["geography"] = block_geography_to_json(block.header, blockchain);
            result["coinbasevalue"] = coinbase.outputs.empty() ? 0 : coinbase.outputs[0].value;
            result["foundation_required"] = foundation_required;
            result["foundation_address"] = foundation_required ? built.foundation_address.str() : std::string{};
            result["foundation_value"] = foundation_value;
            result["interest_distribution_required"] = built.interest_distribution_included;
            result["longpollid"] = make_gbt_longpoll_id(template_tip_hash, post_mempool_seq);
            result["blockhash"] = hash256_to_hex_string(block_hash);
            result["blockhex"] = bytes_to_hex_string(block.serialize());

            json txs = json::array();
            for (size_t i = 1; i < block.transactions.size(); ++i) {
                const auto& tx = block.transactions[i];
                const bytes raw_tx = tx.serialize();
                json item;
                item["txid"] = hash256_to_hex_string(tx.get_hash());
                item["data"] = bytes_to_hex_string(raw_tx);
                item["fee"] = (i - 1 < built.tx_fees.size()) ? built.tx_fees[i - 1] : Amount{0};
                item["weight"] = raw_tx.size();
                item["type"] = static_cast<int>(tx.type);
                item["mandatory"] = (tx.type == core::TransactionType::INTEREST_DISTRIBUTION);
                txs.push_back(std::move(item));
            }
            result["transactions"] = std::move(txs);

            if (!requested_timestamp.has_value()) {
                const Hash256 post_tip_hash = blockchain.get_active_tip_snapshot().hash;
                const uint64_t post_wall_sec = current_unix_time_seconds();
                if (post_tip_hash == template_tip_hash &&
                    post_mempool_seq == pre_mempool_seq &&
                    post_wall_sec == pre_wall_sec) {
                    std::lock_guard<std::mutex> cache_lock(gbt_cache_mutex_);
                    std::erase_if(gbt_cache_, [&](const GbtCacheEntry& entry) {
                        return entry.tip_hash != post_tip_hash ||
                               entry.mempool_seq != post_mempool_seq ||
                               entry.wall_time_sec != post_wall_sec ||
                               entry.mining_address == address_key;
                    });
                    while (gbt_cache_.size() >= kMaxGbtCacheEntries) {
                        gbt_cache_.pop_front();
                    }
                    gbt_cache_.push_back(GbtCacheEntry{
                        post_tip_hash,
                        post_mempool_seq,
                        address_key,
                        post_wall_sec,
                        result
                    });
                }
            }
            return result;
        },
        .category = "mining",
        .help = "getblocktemplate {\"address\":\"...\",\"timestamp\":n,\"longpollid\":\"<tip>:<seq>\"} | \"address\"\n\nВозвращает шаблон блока для внешнего майнинга. Адрес награды обязателен и не подставляется из кошелька ноды. Необязательный timestamp проходит обычные consensus-проверки времени. Необязательный longpollid ожидает смену tip или mempool. geography содержит точку WGS 84 в GeoJSON [долгота,широта] и границы ячейки geo_tag; точка пересчитывается из хеша и MTP родителя шаблона.\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::MINER,
        .param_names = {"request"}
    });

    register_method({
        .name = "submitblock",
        .method = [this](const json& params) -> json {
            const std::string hex = required_param(params, 0, "Нужен hex блока").get<std::string>();
            if (hex.size() > consensus::params::MAX_BLOCK_SIZE * 2) {
                throw RPCException(RPC_INVALID_PARAMETER, "Размер блока превышает максимальный лимит");
            }
            bytes raw;
            if (!hex_to_bytes_checked(hex, raw)) {
                throw RPCException(RPC_DESERIALIZATION_ERROR, "Некорректный hex блока");
            }
            if (raw.size() > consensus::params::MAX_BLOCK_SIZE) {
                throw RPCException(RPC_INVALID_PARAMETER, "Размер блока превышает максимальный лимит");
            }

            core::Block block;
            try {
                block = core::Block::deserialize(raw);
            } catch (...) {
                throw RPCException(RPC_DESERIALIZATION_ERROR, "Не удалось декодировать блок");
            }

            const auto submission = require_chain_mutations().process_block(block);
            if (submission.active_tip_changed) {
                clear_gbt_cache();
                notify_gbt_longpoll_waiters();
            }
            if (!submission.is_accepted()) {
                return submission.reject_reason.empty()
                    ? "block-submission-failed"
                    : submission.reject_reason;
            }
            if (submission.already_known) {
                return submission.block_is_active ? "duplicate" : "duplicate-inconclusive";
            }
            if (!submission.block_is_active) {
                return "inconclusive";
            }
            return nullptr;
        },
        .category = "mining",
        .help = "submitblock \"hex\"\n\nОтправляет найденный блок в ноду.\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::MINER,
        .param_names = {"hex"},
        .mutates = true,
        .side_effects = "validates and submits a block to the local chain"
    });
}

} // namespace geocoin::rpc
