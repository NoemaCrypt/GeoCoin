#include "geocoin/rpc/rpc_server.hpp"
#include "rpc_mining_helpers.hpp"

#include "geocoin/rpc/rpc_params.hpp"
#include "geocoin/core/blockchain.hpp"
#include "geocoin/network/mempool.hpp"
#include "geocoin/consensus/chainparams.hpp"
#include <algorithm>
#include <cmath>

namespace geocoin::rpc {

namespace {

// Measure work over (start, end] and time between those same two headers.
// Genesis is outside the sampled mining history.
double network_hashps(const core::Blockchain& blockchain, const node::NodeInfoService* info,
                      Height end, int blocks, bool* limited = nullptr) {
    require_height_available_for_mining_rpc(info, end);
    if (end <= 1 || blocks <= 0) return 0.0;

    Height start = end - std::min<Height>(blocks, end - 1);
    if (limited && info && info->is_pruned_mode()) {
        const Height first = info->get_pruned_data_info().first_available_height;
        if (start < first) {
            *limited = true;
            start = first;
        }
    }
    while (start < end) {
        if (!limited) require_height_available_for_mining_rpc(info, start);
        uint256 work;
        Timestamp elapsed = 0;
        if (!blockchain.get_active_work_span(start, end, work, elapsed)) return 0.0;
        if (elapsed > 0) {
            double hashes = 0.0;
            for (int i = 3; i >= 0; --i) {
                hashes = std::ldexp(hashes, 64) + static_cast<double>(work.data[i]);
            }
            return hashes / static_cast<double>(elapsed);
        }
        // A pair of blocks can have equal or out-of-order timestamps.
        if (start <= 1 || end - start >= 5000) break;
        if (limited && info && info->is_height_pruned_for_api(start - 1)) {
            *limited = true;
            break;
        }
        --start;
    }
    return 0.0;
}

} // namespace

void RPCServer::register_mining_info_methods() {
    register_method({
        .name = "getmininginfo",
        .method = [this](const json& params) -> json {
            (void)params;
            auto& blockchain = require_blockchain();

            json result;
            const Height height = blockchain.get_height();
            result["blocks"] = height;
            result["currentblocksize"] = 0;
            result["currentblocktx"] = 0;

            auto* tip = blockchain.get_tip();
            if (tip) {
                result["difficulty"] = bits_to_difficulty(tip->get_bits());
            } else {
                result["difficulty"] = 1.0;
            }

            result["errors"] = "";
            result["pooledtx"] = mempool_ ? static_cast<uint64_t>(mempool_->size()) : 0;
            result["chain"] = consensus::Params().network_id();

            bool limited = false;
            result["networkhashps"] = network_hashps(blockchain, node_services_.info.get(), height, 120, &limited);
            if (limited) {
                result["warnings"] = "networkhashps limited by pruned node history window";
            }

            if (node_services_.info) {
                const auto status = node_services_.info->get_status();
                result["generate"] = status.mining;
                result["genproclimit"] = static_cast<int>(status.mining_threads);
                result["hashrate"] = status.hashrate;
            } else {
                result["generate"] = false;
                result["genproclimit"] = 0;
                result["hashrate"] = 0.0;
            }

            return result;
        },
        .category = "mining",
        .help = "getmininginfo\n\nВозвращает объект с информацией о майнинге.\n\nРезультат:\n{\n  \"blocks\": nnn,             (numeric) текущее количество блоков\n  \"currentblocksize\": nnn,   (numeric) размер последнего блока\n  \"currentblocktx\": nnn,     (numeric) количество транзакций в последнем блоке\n  \"difficulty\": xxx.xxxxx    (numeric) текущая сложность\n  \"errors\": \"...\"            (string) текущие ошибки\n  \"networkhashps\": nnn,      (numeric) хешрейт сети\n  \"pooledtx\": n              (numeric) размер mempool\n  \"chain\": \"xxxx\",           (string) текущая сеть\n}\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::MINER
    });

    register_method({
        .name = "getmempoolinfo",
        .method = [this](const json& params) -> json {
            (void)params;
            auto& mempool = require_mempool();

            const auto stats = mempool.get_stats();
            json result;
            result["size"] = stats.tx_count;
            result["bytes"] = stats.total_size;
            result["usage"] = stats.total_size;
            result["maxmempool"] = mempool.max_size_limit();
            result["total_fee_angles"] = stats.total_fees;
            result["min_fee_per_byte"] = stats.min_fee_per_byte;
            result["max_fee_per_byte"] = stats.max_fee_per_byte;
            result["avg_fee_per_byte"] = stats.avg_fee_per_byte;
            result["transactions_updated"] = mempool.get_transactions_updated();
            return result;
        },
        .category = "mempool",
        .help = "getmempoolinfo\n\nВозвращает read-only статистику mempool.\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::MINER,
        .capabilities = {"readonly", "miner"}
    });

    register_method({
        .name = "getnetworkhashps",
        .method = [this](const json& params) -> json {
            auto& blockchain = require_blockchain();

            const int blocks = optional_param<int>(params, 0, 120);
            const int height = optional_param<int>(params, 1, -1);
            const Height end = height < 0 ? blockchain.get_height() : static_cast<Height>(height);
            return network_hashps(blockchain, node_services_.info.get(), end, blocks);
        },
        .category = "mining",
        .help = "getnetworkhashps ( blocks height )\n\nВозвращает оценку хешрейта сети в хешах в секунду на основе chainwork.\n\nАргументы:\n1. blocks     (numeric, optional, default=120) Количество блоков для оценки\n2. height     (numeric, optional, default=-1) Высота для оценки (-1 = текущая)\n\nРезультат:\nx             (numeric) Хеши в секунду\n",
        .requires_wallet = false,
        .required_role = RPCAuthRole::MINER,
        .param_names = {"blocks", "height"}
    });
}

} // namespace geocoin::rpc
