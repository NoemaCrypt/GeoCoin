#include "geocoin/node/node_config_loader.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/node/cpu_topology.hpp"
#include "geocoin/node/node_key.hpp"
#include "geocoin/node/node.hpp"
#include "geocoin/network/dns_seeds.h"
#include "geocoin/utils/secret_file.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include "geocoin/utils/windows_secure_file.hpp"
#else
#include <sys/stat.h>
#endif

using namespace geocoin;

namespace {

int failures = 0;

void check(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        ++failures;
    }
}

void test_pruned_retention_required() {
    node::NodeConfig config;
    config.node_type = node::NodeType::PRUNED;
    config.pruned_block_retention = 0;

    std::string error;
    check(!node::validate_node_config(config, error), "zero pruned retention is rejected");
    check(error.find("pruned-blocks") != std::string::npos, "retention error mentions pruned-blocks");

    // F-NODE-02: deleting old blocks requires retention >= MAX_REORG_DEPTH + 1 (145),
    // while keeping old blocks allows small retention values for API/tests.
    constexpr Height kMinDeleteRetention = consensus::params::MAX_REORG_DEPTH + 1;
    config.pruned_delete_old_blocks = true;
    config.pruned_block_retention = kMinDeleteRetention - 1;
    error.clear();
    check(!node::validate_node_config(config, error),
          "F-NODE-02 pruned retention below MAX_REORG_DEPTH + 1 is rejected when deleting old blocks");
    check(error.find("pruned-blocks") != std::string::npos &&
              error.find(std::to_string(kMinDeleteRetention)) != std::string::npos,
          "F-NODE-02 retention error reports minimum retention");

    config.pruned_block_retention = 10;
    error.clear();
    check(!node::validate_node_config(config, error),
          "F-NODE-02 tiny pruned retention is rejected when deleting old blocks");

    config.pruned_block_retention = kMinDeleteRetention;
    error.clear();
    check(node::validate_node_config(config, error),
          "F-NODE-02 pruned retention equal to MAX_REORG_DEPTH + 1 is accepted");

    config.pruned_delete_old_blocks = false;
    config.pruned_block_retention = 10;
    error.clear();
    check(node::validate_node_config(config, error),
          "F-NODE-02 small pruned retention remains accepted when pruned_delete_old_blocks is false");
}

void test_pruned_archive_conflict() {
    node::NodeConfig config;
    config.node_type = node::NodeType::PRUNED;
    config.archive = true;

    std::string error;
    check(!node::validate_node_config(config, error), "pruned archive conflict is rejected");
    check(error.find("archive=1") != std::string::npos, "archive error mentions archive=1");
}

void test_pruned_index_delete_normalization() {
    node::NodeConfig config;
    config.node_type = node::NodeType::PRUNED;
    config.pruned_delete_old_blocks = false;
    config.pruned_delete_old_indexes = true;

    std::string error;
    check(node::validate_node_config(config, error), "valid pruned config is accepted");
    check(!config.pruned_delete_old_indexes, "index delete is disabled when block delete is disabled");
}

void test_full_config_allows_archive() {
    node::NodeConfig config;
    config.node_type = node::NodeType::FULL;
    config.archive = true;

    std::string error;
    check(node::validate_node_config(config, error), "full archive config is accepted");
}

std::filesystem::path write_temp_config(const std::string& body) {
    const auto path = std::filesystem::temp_directory_path() /
        ("geocoin-node-config-loader-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".conf");
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << body;
    return path;
}

void test_storage_config_file_values() {
    const auto path = write_temp_config(
        "db-profile=fast-sync\n"
        "db-write-buffer-mb= 64 \n"
        "db-cache-mb= 128 \n"
        "db-max-background-jobs=+4\n"
        "db-unsafe-disable-wal-during-ibd=1\n"
        "node-type=pruned\n"
        "pruned-blocks=42\n"
        "pruned-keep-old-blocks=1\n"
        "pruned-delete-old-indexes=1\n"
    );

    node::NodeConfig config;
    node::apply_storage_config_from_file(config, path.string());

    check(config.db_profile == "fast-sync", "db-profile is loaded from file");
    check(config.db_write_buffer_mb == 64, "db-write-buffer-mb is loaded from file");
    check(config.db_cache_mb == 128, "db-cache-mb is loaded from file");
    check(config.db_max_background_jobs == 4, "db-max-background-jobs is loaded from file");
    check(config.db_unsafe_disable_wal_during_ibd, "unsafe WAL flag is loaded from file");
    check(config.node_type == node::NodeType::PRUNED, "node-type is loaded from file");
    check(config.pruned_block_retention == 42, "pruned-blocks is loaded from file");
    check(!config.pruned_delete_old_blocks, "pruned-keep-old-blocks flips delete flag");

    std::string error;
    check(node::validate_node_config(config, error), "loaded pruned config validates");
    check(!config.pruned_delete_old_indexes, "index delete is normalized when old blocks are kept");

    std::filesystem::remove(path);
}

void test_storage_config_false_aliases_and_explicit_overrides() {
    const auto path = write_temp_config(
        "db-profile=unsafe-benchmark\n"
        "db-write-buffer-mb=999\n"
        "db-cache-mb=777\n"
        "db-max-background-jobs=+5\n"
        "db-unsafe-disable-wal-during-ibd= off \n"
        "node-type= FULL \n"
        "pruned-delete-old-blocks=no\n"
        "pruned-keep-old-indexes=yes\n"
        "db-backend=rocksdb\n"
    );

    node::NodeConfig config;
    config.db_profile = "safe";
    config.db_write_buffer_mb = 11;
    config.db_cache_mb = 22;
    config.db_max_background_jobs = 33;
    config.db_unsafe_disable_wal_during_ibd = true;
    config.db_profile_explicit = true;
    config.db_write_buffer_explicit = true;
    config.db_cache_explicit = true;
    config.db_max_background_jobs_explicit = true;
    config.db_unsafe_wal_explicit = true;

    node::apply_storage_config_from_file(config, path.string());

    check(config.db_backend == "rocksdb", "supported db-backend is accepted");
    check(config.db_profile == "safe", "explicit db-profile is not overwritten");
    check(config.db_write_buffer_mb == 11, "explicit write buffer is not overwritten");
    check(config.db_cache_mb == 22, "explicit cache is not overwritten");
    check(config.db_max_background_jobs == 33, "explicit background jobs is not overwritten");
    check(config.db_unsafe_disable_wal_during_ibd, "explicit WAL flag is not overwritten");
    check(config.node_type == node::NodeType::FULL, "node-type parser accepts spaced uppercase full");
    check(!config.pruned_delete_old_blocks, "boolean no disables old block deletion");
    check(!config.pruned_delete_old_indexes, "keep old indexes disables old index deletion");

    std::filesystem::remove(path);
}

void test_invalid_config_values_are_rejected() {
    const auto invalid_node_type = write_temp_config("node-type=archive\n");
    node::NodeConfig bad_type;
    bool threw = false;
    try {
        node::apply_storage_config_from_file(bad_type, invalid_node_type.string());
    } catch (const std::runtime_error&) {
        threw = true;
    }
    check(threw, "invalid node-type throws");
    std::filesystem::remove(invalid_node_type);

    const auto path = write_temp_config(
        "db-write-buffer-mb=\n"
        "db-cache-mb=184467440737095516160\n"
        "db-profile=\n"
        "db-max-background-jobs=2147483648\n"
        "db-unsafe-disable-wal-during-ibd=maybe\n"
        "node-type=pruned\n"
        "pruned-blocks=184467440737095516160\n"
    );

    node::NodeConfig config;
    threw = false;
    try {
        node::apply_storage_config_from_file(config, path.string());
    } catch (const std::runtime_error&) {
        threw = true;
    }
    check(threw, "invalid known config values fail fast");

    std::filesystem::remove(path);

    const auto legacy_backend = write_temp_config("db-backend=leveldb\n");
    threw = false;
    try {
        node::apply_storage_config_from_file(config, legacy_backend.string());
    } catch (const std::runtime_error&) {
        threw = true;
    }
    check(threw, "unsupported legacy db-backend is rejected");
    std::filesystem::remove(legacy_backend);
}

void test_default_config_and_node_type_names() {
    const auto existing_path = write_temp_config("keep-this=1\n");
    node::write_default_node_config_if_missing(existing_path.string(), "degree");
    std::ifstream existing_in(existing_path, std::ios::binary);
    std::string existing_body;
    std::getline(existing_in, existing_body);
    existing_in.close();
    check(existing_body == "keep-this=1", "existing default config file is not overwritten");
    std::filesystem::remove(existing_path);

    const auto missing_path = std::filesystem::temp_directory_path() /
        ("geocoin-node-config-default-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".conf");
    std::filesystem::remove(missing_path);
    node::write_default_node_config_if_missing(missing_path.string(), "degree");
    std::ifstream generated_in(missing_path, std::ios::binary);
    std::string generated_body(
        (std::istreambuf_iterator<char>(generated_in)),
        std::istreambuf_iterator<char>()
    );
    generated_in.close();
    check(generated_body.find("GeoCoin configuration") != std::string::npos,
          "missing default config file is generated");
    check(generated_body.find("rpc-rate-limit=0") != std::string::npos,
          "default config disables RPC request rate limit");
    check(generated_body.find("rpc-max-connections=0") != std::string::npos,
          "default config disables RPC connection cap");
    check(generated_body.find("rpc-max-connections-per-ip=0") != std::string::npos,
          "default config disables per-IP RPC connection cap");
    node::NodeConfig generated_config;
    node::apply_runtime_config_from_file(generated_config, missing_path.string());
    check(generated_config.seed_nodes == std::vector<std::string>{"45.12.114.4:3030"},
          "fresh mainnet config loads a persistent peer without DNS");
    node::NodeConfig disabled_config;
    disabled_config.enable_auto_connect = false;
    node::apply_runtime_config_from_file(disabled_config, missing_path.string());
    check(!disabled_config.enable_auto_connect,
          "default peer does not override disabled auto-connect");
    std::filesystem::remove(missing_path);

    for (const auto* network_id : {"degree-test", "degree-load"}) {
        node::write_default_node_config_if_missing(missing_path.string(), network_id);
        node::NodeConfig isolated_config;
        isolated_config.network = network_id;
        node::apply_runtime_config_from_file(isolated_config, missing_path.string());
        check(isolated_config.seed_nodes.empty(),
              std::string(network_id) + " default config does not include mainnet peers");
        std::filesystem::remove(missing_path);
    }

    const auto mainnet_seeds = network::get_hardcoded_seed_nodes(false);
    check(!mainnet_seeds.empty() && mainnet_seeds.front() == "45.12.114.4:3030",
          "existing mainnet configs also bootstrap from a literal IP without DNS");
    for (const auto* endpoint : {"188.130.154.62:3030", "217.60.37.56:3030", "31.58.79.166:3030",
                                "seed1.geocoin.network:3030", "seed2.geocoin.network:3030",
                                "seed3.geocoin.network:3030", "seed4.geocoin.network:3030"}) {
        check(std::count(mainnet_seeds.begin(), mainnet_seeds.end(), endpoint) == 1,
              std::string("verified seed is present exactly once: ") + endpoint);
    }
    const auto testnet_seeds = network::get_hardcoded_seed_nodes(true);
    check(testnet_seeds.empty() && network::get_dns_seed_hostnames(true).empty(),
          "isolated testnet never bootstraps from mainnet seeds");
    check(std::none_of(testnet_seeds.begin(), testnet_seeds.end(), [](const auto& endpoint) {
              return endpoint == "45.12.114.4:3030";
          }), "testnet fallback seeds do not include the mainnet peer");

    const node::NodeConfig defaults;
    check(defaults.rpc_rate_limit_max_requests_per_window == 0,
          "NodeConfig defaults to unlimited RPC request rate");
    check(defaults.rpc_max_connections == 0, "NodeConfig defaults to unlimited RPC connections");
    check(defaults.rpc_max_connections_per_ip == 0,
          "NodeConfig defaults to unlimited per-IP RPC connections");

    check(std::string(node::node_type_name(node::NodeType::FULL)) == "full",
          "full node type name is stable");
    check(std::string(node::node_type_name(node::NodeType::PRUNED)) == "pruned",
          "pruned node type name is stable");
    check(std::string(node::node_type_name(static_cast<node::NodeType>(99))) == "unknown",
          "unknown node type name is guarded");
}

void test_runtime_config_file_values() {
    const auto path = write_temp_config(
        "addnode=127.0.0.1:19000\n"
        "addnode=127.0.0.1:19001\n"
        "archive=1\n"
        "no-auto-connect=1\n"
        "allow-offline-mining=1\n"
        "mempool-delegation-safety-margin-sec=90\n"
        "activation-manifest=custom-activation.json\n"
        "policy-checkpoint-interval=55\n"
        "policy-checkpoint-confirmations=12\n"
        "allow-deep-reorg=1\n"
        "rpc-rate-limit=120\n"
        "rpc-max-connections=32\n"
        "rpc-max-connections-per-ip=8\n"
    );

    node::NodeConfig config;
    node::apply_runtime_config_from_file(config, path.string());

    check(config.seed_nodes.size() == 2, "addnode values are loaded from file");
    check(config.archive, "archive is loaded from runtime config");
    check(!config.enable_auto_connect, "no-auto-connect disables auto-connect");
    check(config.allow_offline_mining, "allow-offline-mining is loaded from runtime config");
    check(config.mempool_delegation_safety_margin_sec == 90,
          "mempool-delegation-safety-margin-sec is loaded from runtime config");
    check(config.activation_manifest_path == "custom-activation.json", "activation manifest path is loaded");
    check(config.policy_checkpoint_interval == 55, "policy checkpoint interval is loaded");
    check(config.policy_checkpoint_confirmations == 12, "policy checkpoint confirmations are loaded");
    check(config.allow_deep_reorg, "allow-deep-reorg is loaded");
    check(config.rpc_rate_limit_max_requests_per_window == 120, "rpc-rate-limit is loaded");
    check(config.rpc_max_connections == 32, "rpc-max-connections is loaded");
    check(config.rpc_max_connections_per_ip == 8, "rpc-max-connections-per-ip is loaded");

    std::filesystem::remove(path);

    const auto unlimited_path = write_temp_config(
        "rpc-rate-limit=0\n"
        "rpc-max-connections=0\n"
        "rpc-max-connections-per-ip=0\n"
    );
    node::NodeConfig unlimited;
    unlimited.rpc_rate_limit_max_requests_per_window = 120;
    unlimited.rpc_max_connections = 16;
    unlimited.rpc_max_connections_per_ip = 4;
    node::apply_runtime_config_from_file(unlimited, unlimited_path.string());
    check(unlimited.rpc_rate_limit_max_requests_per_window == 0,
          "rpc-rate-limit=0 stays unlimited instead of falling back");
    check(unlimited.rpc_max_connections == 0, "rpc-max-connections=0 stays unlimited");
    check(unlimited.rpc_max_connections_per_ip == 0, "rpc-max-connections-per-ip=0 stays unlimited");
    std::filesystem::remove(unlimited_path);
}

void test_runtime_config_preserves_explicit_and_absolute_paths() {
    const auto path = write_temp_config(
        "archive=1\n"
        "no-auto-connect=0\n"
        "allow-offline-mining=0\n"
        "mempool-delegation-safety-margin-sec=0\n"
        "activation-manifest=/tmp/geocoin-activation.json\n"
        "policy-checkpoint-interval=64\n"
        "policy-checkpoint-confirmations=12\n"
        "allow-deep-reorg=off\n"
        "rpc-rate-limit=99\n"
        "rpc-max-connections=16\n"
        "rpc-max-connections-per-ip=4\n"
    );

    node::NodeConfig config;
    config.archive = true;
    config.enable_auto_connect = true;
    config.allow_offline_mining = true;
    config.mempool_delegation_safety_margin_sec = 45;
    config.activation_manifest_path = "already-set.json";
    config.policy_checkpoint_interval = 10;
    config.policy_checkpoint_confirmations = 11;
    config.allow_deep_reorg = true;
    config.rpc_rate_limit_max_requests_per_window = 7;
    config.rpc_rate_limit_explicit = true;

    node::apply_runtime_config_from_file(config, path.string());

    check(config.archive, "archive stays enabled when already explicit true");
    check(config.enable_auto_connect, "no-auto-connect=0 keeps auto-connect enabled");
    check(config.allow_offline_mining, "explicit allow_offline_mining is preserved when config sets 0");
    check(config.mempool_delegation_safety_margin_sec == 0,
          "mempool-delegation-safety-margin-sec=0 disables margin");
    check(config.activation_manifest_path == "already-set.json",
          "existing activation manifest path is preserved");
    check(config.policy_checkpoint_interval == 64,
          "valid policy checkpoint interval is applied");
    check(config.policy_checkpoint_confirmations == 12,
          "valid policy checkpoint confirmations are applied");
    check(!config.allow_deep_reorg, "allow-deep-reorg=off disables deep reorg");
    check(config.rpc_rate_limit_max_requests_per_window == 7,
          "explicit rpc-rate-limit is not overwritten by config file");
    check(config.rpc_max_connections == 16, "rpc-max-connections is loaded when not explicit");
    check(config.rpc_max_connections_per_ip == 4, "rpc-max-connections-per-ip is loaded when not explicit");

    node::NodeConfig relative;
    relative.data_dir = "/var/lib/geocoin";
    check(node::resolve_activation_manifest_path(relative) ==
              "/var/lib/geocoin/activation-manifest.json",
          "default activation manifest resolves under data dir");
    relative.activation_manifest_path = "rollout.json";
    check(node::resolve_activation_manifest_path(relative) == "/var/lib/geocoin/rollout.json",
          "relative activation manifest resolves under data dir");
    relative.activation_manifest_path = "/etc/geocoin/rollout.json";
    check(node::resolve_activation_manifest_path(relative) == "/etc/geocoin/rollout.json",
          "absolute activation manifest path is preserved");
    relative.activation_manifest_path = "C:\\geocoin\\rollout.json";
    check(node::resolve_activation_manifest_path(relative) == "C:\\geocoin\\rollout.json",
          "drive-style activation manifest path is preserved");

    std::filesystem::remove(path);
}

void test_network_data_dir_resolution() {
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() / "geocoin-datadir-resolution";
    const std::string network = "degree";
    const auto resolve = [&](const std::string& configured) {
        return node::resolve_network_data_dir(configured, network).lexically_normal();
    };

    check(resolve((root / "data").string()) == (root / "data" / network).lexically_normal(),
          "network id is appended to a plain base directory");
    check(resolve((root / "data" / network).string()) == (root / "data" / network).lexically_normal(),
          "an explicit network directory is used as-is");

    // Regression: a trailing separator used to make filename() empty, so the
    // network id was appended again and the node silently opened
    // "<dir>/degree/degree" instead of the existing "<dir>/degree" chain.
    const std::string with_trailing_separator = (root / "data" / network).string() + "/";
    check(resolve(with_trailing_separator) == (root / "data" / network).lexically_normal(),
          "a trailing separator does not nest a second network directory");
    const std::string with_dot_segment = (root / "data" / network / ".").string();
    check(resolve(with_dot_segment) == (root / "data" / network).lexically_normal(),
          "a trailing dot segment does not nest a second network directory");
    const std::string base_with_trailing_separator = (root / "data").string() + "/";
    check(resolve(base_with_trailing_separator) == (root / "data" / network).lexically_normal(),
          "a trailing separator on the base directory still appends the network id once");

    check(resolve("") == (fs::path("data") / network).lexically_normal(),
          "an empty data dir falls back to ./data/<network>");
    check(node::resolve_network_data_dir("/", network) == fs::path("/") / network,
          "the filesystem root gets the network id appended");
    check(resolve((root / "data" / "degree-test").string()) ==
              (root / "data" / "degree-test" / network).lexically_normal(),
          "another network's directory is not mistaken for this network");
}

void test_cpu_mining_thread_limits() {
    const size_t limit = node::cpu_mining_thread_limit();
    check(limit >= 1, "CPU mining thread limit is at least one thread");
    check(limit == node::cpu_mining_topology().capacity(), "CPU mining limit follows OS-allowed topology");
    check(node::clamp_cpu_mining_threads(0) == 1, "zero requested mining threads clamps to one");
    check(node::clamp_cpu_mining_threads(limit + 1024) == limit, "oversized mining thread request clamps to runtime limit");
}

void test_strict_numeric_config_values() {
    for (const auto& [body, label] : std::vector<std::pair<std::string, std::string>>{
             {"db-write-buffer-mb=64junk\n", "db-write-buffer-mb trailing junk"},
             {"db-cache-mb=1 2\n", "db-cache-mb internal whitespace"},
             {"db-max-background-jobs=4x\n", "db-max-background-jobs trailing junk"},
             {"pruned-blocks=42tail\n", "pruned-blocks trailing junk"},
         }) {
        const auto storage_path = write_temp_config(body);
        node::NodeConfig storage_config;
        bool rejected = false;
        try {
            node::apply_storage_config_from_file(storage_config, storage_path.string());
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        check(rejected, label + " is rejected with a hard error");
        std::filesystem::remove(storage_path);
    }

    for (const auto& [body, label] : std::vector<std::pair<std::string, std::string>>{
             {"policy-checkpoint-interval=55junk\n", "policy-checkpoint-interval trailing junk"},
             {"policy-checkpoint-confirmations=1 2\n", "policy-checkpoint-confirmations whitespace"},
             {"policy-checkpoint-confirmations=-1\n", "negative checkpoint confirmations"},
             {"rpc-rate-limit=12x\n", "rpc-rate-limit trailing junk"},
             {"rpc-max-connections=1 2\n", "rpc-max-connections whitespace"},
             {"allow-offline-mining=maybe\n", "allow-offline-mining invalid bool"},
             {"mempool-delegation-safety-margin-sec=-5\n", "negative delegation safety margin"},
         }) {
        const auto runtime_path = write_temp_config(body);
        node::NodeConfig runtime_config;
        bool rejected = false;
        try {
            node::apply_runtime_config_from_file(runtime_config, runtime_path.string());
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        check(rejected, label + " is rejected with a hard error");
        std::filesystem::remove(runtime_path);
    }
}

void test_unknown_duplicate_and_versioned_config_are_rejected() {
    const auto unknown_path = write_temp_config("config-version=1\ntotally-unknown-option=1\n");
    node::NodeConfig unknown_config;
    bool unknown_threw = false;
    try {
        node::apply_storage_config_from_file(unknown_config, unknown_path.string());
    } catch (const std::runtime_error&) {
        unknown_threw = true;
    }
    check(unknown_threw, "unknown geocoin.conf options are rejected instead of ignored");
    std::filesystem::remove(unknown_path);

    const auto legacy_path = write_temp_config(
        "config-version=1\n"
        "network=degree\n"
        "rpcbind=127.0.0.1\n"
        "rpcport=3033\n"
        "listen=1\n"
        "port=3030\n"
    );
    node::NodeConfig legacy_config;
    node::apply_storage_config_from_file(legacy_config, legacy_path.string());
    node::apply_runtime_config_from_file(legacy_config, legacy_path.string());
    check(legacy_config.network == "degree" && legacy_config.p2p_port == 0 && legacy_config.rpc_port == 0,
          "published v1 runtime-only keys remain accepted but cannot override CLI/runtime state");
    std::filesystem::remove(legacy_path);

    const auto duplicate_path = write_temp_config("archive=0\narchive=1\n");
    node::NodeConfig duplicate_config;
    bool duplicate_threw = false;
    try {
        node::apply_runtime_config_from_file(duplicate_config, duplicate_path.string());
    } catch (const std::runtime_error&) {
        duplicate_threw = true;
    }
    check(duplicate_threw, "duplicate singleton geocoin.conf options are rejected");
    std::filesystem::remove(duplicate_path);

    const auto version_path = write_temp_config("config-version=2\n");
    node::NodeConfig version_config;
    bool version_threw = false;
    try {
        node::apply_storage_config_from_file(version_config, version_path.string());
    } catch (const std::runtime_error&) {
        version_threw = true;
    }
    check(version_threw, "unsupported geocoin.conf schema versions are rejected");
    std::filesystem::remove(version_path);
}

void test_node_key_secure_lifecycle() {
    const auto suffix = std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()
    );
    const auto root = std::filesystem::temp_directory_path() / ("geocoin-node-key-" + suffix);
    std::error_code ec;
    std::filesystem::remove_all(root, ec);

    const bytes first = node::load_or_create_node_key(root);
    const bytes second = node::load_or_create_node_key(root);
    check(first.size() == 32, "node key generator returns exactly 32 bytes");
    check(first == second, "existing node identity key is loaded without rotation");
    check(std::filesystem::file_size(root / "node.key", ec) == 32 && !ec,
          "persisted node identity key has exact size");
#if !defined(_WIN32)
    struct stat st {};
    check(::lstat((root / "node.key").c_str(), &st) == 0 &&
              S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600,
          "node identity key is a regular owner-only file");
#endif
    std::filesystem::remove_all(root, ec);

    const auto malformed = std::filesystem::temp_directory_path() /
        ("geocoin-node-key-malformed-" + suffix);
    std::filesystem::create_directories(malformed, ec);
    {
        std::ofstream out(malformed / "node.key", std::ios::binary | std::ios::trunc);
        out << "bad";
    }
    bool malformed_threw = false;
    try {
        (void)node::load_or_create_node_key(malformed);
    } catch (const std::runtime_error&) {
        malformed_threw = true;
    }
    check(malformed_threw, "malformed node key is rejected instead of rotated");
    check(std::filesystem::file_size(malformed / "node.key", ec) == 3 && !ec,
          "malformed node key is not overwritten");
    std::filesystem::remove_all(malformed, ec);

#if !defined(_WIN32)
    const auto permissive_root = std::filesystem::temp_directory_path() /
        ("geocoin-node-key-permissive-" + suffix);
    std::filesystem::create_directories(permissive_root, ec);
    const auto permissive_key = permissive_root / "node.key";
    {
        std::ofstream out(permissive_key, std::ios::binary | std::ios::trunc);
        out << std::string(32, 'p');
    }
    check(::chmod(permissive_key.c_str(), 0644) == 0,
          "permissive node key fixture is made group/world-readable");
    bool permissive_threw = false;
    try {
        (void)node::load_or_create_node_key(permissive_root);
    } catch (const std::runtime_error&) {
        permissive_threw = true;
    }
    check(permissive_threw,
          "existing group/world-readable node identity key is rejected");
    struct stat permissive_stat {};
    check(::lstat(permissive_key.c_str(), &permissive_stat) == 0 &&
              (permissive_stat.st_mode & 0777) == 0644,
          "loader does not hide a prior node-key exposure by silently chmodding it");
    std::filesystem::remove_all(permissive_root, ec);

    const auto symlink_root = std::filesystem::temp_directory_path() /
        ("geocoin-node-key-symlink-" + suffix);
    std::filesystem::create_directories(symlink_root, ec);
    const auto target = symlink_root / "target";
    {
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        out << std::string(32, 'x');
    }
    std::filesystem::create_symlink(target, symlink_root / "node.key", ec);
    check(!ec, "node key symlink fixture is created");
    bool symlink_threw = false;
    try {
        (void)node::load_or_create_node_key(symlink_root);
    } catch (const std::runtime_error&) {
        symlink_threw = true;
    }
    check(symlink_threw, "node key symlink is rejected");
    std::filesystem::remove_all(symlink_root, ec);

    // F-NODE-07: FIFO/named-pipe at node.key must fail immediately (O_NONBLOCK) without hanging.
    const auto fifo_root = std::filesystem::temp_directory_path() /
        ("geocoin-node-key-fifo-" + suffix);
    std::filesystem::create_directories(fifo_root, ec);
    const auto fifo_key = fifo_root / "node.key";
    check(::mkfifo(fifo_key.c_str(), 0600) == 0, "node key FIFO fixture is created");
    bool fifo_threw = false;
    try {
        (void)node::load_or_create_node_key(fifo_root);
    } catch (const std::runtime_error&) {
        fifo_threw = true;
    }
    check(fifo_threw, "F-NODE-07 FIFO node.key is rejected immediately without blocking");
    std::filesystem::remove_all(fifo_root, ec);
#endif
}

void test_secret_file_security() {
    const auto suffix = std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()
    );
    const auto root = std::filesystem::temp_directory_path() /
        ("geocoin-secret-file-" + suffix);
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    const auto secret_path = root / "rpc.pass";
    {
        std::ofstream out(secret_path, std::ios::binary | std::ios::trunc);
        out << "unit-secret\n";
    }
#if defined(_WIN32)
    bool inherited_threw = false;
    try {
        (void)utils::read_secret_file(secret_path, "test secret");
    } catch (const std::runtime_error&) {
        inherited_threw = true;
    }
    check(inherited_threw, "secret file with inherited Windows ACEs is rejected");

    {
        utils::ScopedWindowsHandle handle(::CreateFileW(
            secret_path.c_str(),
            GENERIC_READ | READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        ));
        check(handle.get() != INVALID_HANDLE_VALUE,
              "secret fixture handle is opened for DACL restriction");
        if (handle.get() != INVALID_HANDLE_VALUE) {
            check(utils::restrict_file_to_current_user(handle.get()),
                  "secret fixture permissions are restricted to current user");
        }
    }
#else
    check(::chmod(secret_path.c_str(), 0600) == 0, "secret fixture permissions are restricted");
#endif
    check(utils::read_secret_file(secret_path, "test secret") == "unit-secret",
          "private one-line secret file is accepted");

#if !defined(_WIN32)
    check(::chmod(secret_path.c_str(), 0644) == 0, "insecure secret fixture permissions are set");
    bool public_threw = false;
    try {
        (void)utils::read_secret_file(secret_path, "test secret");
    } catch (const std::runtime_error&) {
        public_threw = true;
    }
    check(public_threw, "group/world-readable secret file is rejected");
    check(::chmod(secret_path.c_str(), 0600) == 0, "secret fixture permissions are restored");

    const auto link_path = root / "rpc-link.pass";
    std::filesystem::create_symlink(secret_path, link_path, ec);
    check(!ec, "secret symlink fixture is created");
    bool symlink_threw = false;
    try {
        (void)utils::read_secret_file(link_path, "test secret");
    } catch (const std::runtime_error&) {
        symlink_threw = true;
    }
    check(symlink_threw, "secret file symlink is rejected");

    // F-NODE-07: FIFO must fail immediately (O_NONBLOCK) without blocking waiting for a writer.
    const auto fifo_path = root / "rpc.fifo";
    check(::mkfifo(fifo_path.c_str(), 0600) == 0, "secret FIFO fixture is created");
    bool fifo_threw = false;
    try {
        (void)utils::read_secret_file(fifo_path, "test secret");
    } catch (const std::runtime_error&) {
        fifo_threw = true;
    }
    check(fifo_threw, "F-NODE-07 FIFO secret path is rejected immediately without blocking");
#endif

    {
        std::ofstream out(secret_path, std::ios::binary | std::ios::trunc);
        out << "first\nsecond\n";
    }
#if !defined(_WIN32)
    (void)::chmod(secret_path.c_str(), 0600);
#endif
    bool multiline_threw = false;
    try {
        (void)utils::read_secret_file(secret_path, "test secret");
    } catch (const std::runtime_error& ex) {
        multiline_threw = std::string(ex.what()).find("one line") != std::string::npos;
    }
    check(multiline_threw, "multi-line secret file is rejected");
    std::filesystem::remove_all(root, ec);
}

void test_blocknotify_config_loading_and_validation() {
    const auto path = write_temp_config("blocknotify=/usr/local/bin/geocoin-notify\n");
    {
        node::NodeConfig config;
        node::apply_runtime_config_from_file(config, path.string());
        check(config.block_notify_cmd == "/usr/local/bin/geocoin-notify",
              "POOL-07: blocknotify path loads from runtime config");
        std::string error;
        check(node::validate_node_config(config, error),
              "POOL-07: valid blocknotify path passes validate_node_config");
    }
    {
        node::NodeConfig config;
        config.block_notify_cmd = "/cli/override/notify";
        node::apply_runtime_config_from_file(config, path.string());
        check(config.block_notify_cmd == "/cli/override/notify",
              "POOL-07: CLI blocknotify takes precedence over config file");
    }
    std::filesystem::remove(path);

    const auto empty_path = write_temp_config("blocknotify=   \n");
    {
        node::NodeConfig config;
        bool rejected = false;
        try {
            node::apply_runtime_config_from_file(config, empty_path.string());
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        check(rejected, "POOL-07: empty blocknotify value in config file is rejected");
    }
    std::filesystem::remove(empty_path);

    {
        node::NodeConfig config;
        config.node_type = node::NodeType::FULL;
        config.block_notify_cmd = std::string("/bin/notify") + '\0' + "extra";
        std::string error;
        check(!node::validate_node_config(config, error),
              "POOL-07: blocknotify containing NUL byte is rejected for FULL node");
    }
    {
        node::NodeConfig config;
        config.node_type = node::NodeType::FULL;
        config.block_notify_cmd = "/bin/notify\n/bin/sh";
        std::string error;
        check(!node::validate_node_config(config, error),
              "POOL-07: blocknotify containing newline is rejected");
    }
}

void test_pool12_rpc_profile_and_disable_wallet_config() {
    // Defaults remain 100% backward compatible.
    {
        const node::NodeConfig defaults;
        check(defaults.rpc_profile == "full", "POOL-12: default rpc_profile is full");
        check(!defaults.disable_wallet, "POOL-12: wallet is enabled by default");
        std::string error;
        node::NodeConfig copy = defaults;
        check(node::validate_node_config(copy, error), "POOL-12: default NodeConfig validates");
    }

    // Valid rpc-profile and disable-wallet values load from geocoin.conf.
    for (const auto& profile : std::vector<std::string>{"full", "read-only", "mining-only"}) {
        const auto path = write_temp_config(
            "rpc-profile= " + profile + " \n"
            "disable-wallet=1\n"
        );
        node::NodeConfig config;
        node::apply_runtime_config_from_file(config, path.string());
        check(config.rpc_profile == profile,
              "POOL-12: rpc-profile=" + profile + " loads from config file");
        check(config.disable_wallet, "POOL-12: disable-wallet=1 loads from config file");
        std::string error;
        check(node::validate_node_config(config, error),
              "POOL-12: rpc-profile=" + profile + " passes validate_node_config");
        std::filesystem::remove(path);
    }

    // CLI explicit override takes precedence over geocoin.conf.
    {
        const auto path = write_temp_config(
            "rpc-profile=read-only\n"
            "disable-wallet=1\n"
        );
        node::NodeConfig config;
        config.rpc_profile = "mining-only";
        config.rpc_profile_explicit = true;
        config.disable_wallet = false;
        config.disable_wallet_explicit = true;
        node::apply_runtime_config_from_file(config, path.string());
        check(config.rpc_profile == "mining-only",
              "POOL-12: explicit CLI rpc-profile overrides config file");
        check(!config.disable_wallet,
              "POOL-12: explicit disable-wallet=false is not overwritten by config file");
        std::filesystem::remove(path);
    }
    {
        const auto path = write_temp_config("disable-wallet=0\n");
        node::NodeConfig config;
        config.disable_wallet = true;
        config.disable_wallet_explicit = true;
        node::apply_runtime_config_from_file(config, path.string());
        check(config.disable_wallet,
              "POOL-12: explicit CLI --disable-wallet overrides disable-wallet=0 in config file");
        std::filesystem::remove(path);
    }

    // Invalid rpc-profile and disable-wallet values are rejected strictly.
    for (const auto& [body, label] : std::vector<std::pair<std::string, std::string>>{
             {"rpc-profile=readonly\n", "rpc-profile alias without hyphen"},
             {"rpc-profile=miningonly\n", "rpc-profile miningonly without hyphen"},
             {"rpc-profile=admin\n", "rpc-profile unknown value"},
             {"rpc-profile=\n", "rpc-profile empty"},
             {"rpc-profile=read - only\n", "rpc-profile internal spaces"},
             {"disable-wallet=maybe\n", "disable-wallet invalid bool"},
         }) {
        const auto path = write_temp_config(body);
        node::NodeConfig config;
        bool rejected = false;
        try {
            node::apply_runtime_config_from_file(config, path.string());
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        check(rejected, "POOL-12: " + label + " is rejected");
        std::filesystem::remove(path);
    }

    {
        node::NodeConfig bad_profile;
        bad_profile.rpc_profile = "superuser";
        std::string error;
        check(!node::validate_node_config(bad_profile, error),
              "POOL-12: validate_node_config rejects invalid rpc_profile");
    }
}

}  // namespace

int main() {
    test_pruned_retention_required();
    test_pruned_archive_conflict();
    test_pruned_index_delete_normalization();
    test_full_config_allows_archive();
    test_storage_config_file_values();
    test_storage_config_false_aliases_and_explicit_overrides();
    test_invalid_config_values_are_rejected();
    test_default_config_and_node_type_names();
    test_runtime_config_file_values();
    test_runtime_config_preserves_explicit_and_absolute_paths();
    test_network_data_dir_resolution();
    test_cpu_mining_thread_limits();
    test_strict_numeric_config_values();
    test_unknown_duplicate_and_versioned_config_are_rejected();
    test_node_key_secure_lifecycle();
    test_secret_file_security();
    test_blocknotify_config_loading_and_validation();
    test_pool12_rpc_profile_and_disable_wallet_config();

    if (failures == 0) {
        std::cout << "Node config loader tests passed.\n";
        return 0;
    }

    std::cerr << failures << " node config loader test(s) failed.\n";
    return 1;
}
