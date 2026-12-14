#include "geocoin/node/node.hpp"
#include "node_connection_plan.hpp"

#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/network/addrman.hpp"
#include "geocoin/network/dns_resolver.hpp"
#include "geocoin/network/dns_seeds.h"
#include "geocoin/node/node_runtime.hpp"
#include "geocoin/utils/logger.hpp"
#include "geocoin/utils/logging.hpp"
#include "geocoin/utils/filesystem.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

using geocoin::utils::LogPrintf;

namespace geocoin::node {

using detail::OutboundSlotBudget;
using detail::PeerBootstrapPlan;
using detail::add_bootstrap_endpoints;
using detail::append_runtime_priority_targets;
using detail::build_peer_bootstrap_plan;
using detail::compute_outbound_slot_budget;
using detail::is_self_endpoint;

namespace {

// AddrMan::select() is weighted-random and may keep returning an endpoint that
// PeerManager currently holds in outbound backoff. Look at a few more
// candidates in the same cycle instead of either spinning on the first one or
// recording a connection failure that never happened.
constexpr int kMaxAddrManSelectionsPerCycle = 8;

}  // namespace

void Node::record_outbound_reconnect_target_(const std::string& address, bool manual) {
    if (address.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lock(outbound_reconnect_targets_mutex_);
    const auto it = outbound_reconnect_targets_.find(address);
    if (it != outbound_reconnect_targets_.end()) {
        it->second->consecutive_failures = 0;
        if (manual) {
            it->second->manual = true;
        }
        outbound_reconnect_targets_lru_.splice(
            outbound_reconnect_targets_lru_.begin(),
            outbound_reconnect_targets_lru_,
            it->second
        );
        return;
    }

    if (outbound_reconnect_targets_.size() >= kMaxOutboundReconnectTargets) {
        auto victim = outbound_reconnect_targets_lru_.end();
        for (auto rit = outbound_reconnect_targets_lru_.rbegin();
             rit != outbound_reconnect_targets_lru_.rend();
             ++rit) {
            if (!rit->manual) {
                victim = std::prev(rit.base());
                break;
            }
        }
        if (victim == outbound_reconnect_targets_lru_.end()) {
            if (!manual) {
                return;
            }
            victim = std::prev(outbound_reconnect_targets_lru_.end());
        }
        outbound_reconnect_targets_.erase(victim->address);
        outbound_reconnect_targets_lru_.erase(victim);
    }

    outbound_reconnect_targets_lru_.push_front(OutboundReconnectTarget{address, 0, manual});
    outbound_reconnect_targets_.emplace(address, outbound_reconnect_targets_lru_.begin());
}

void Node::record_outbound_reconnect_failure_(const std::string& address, bool manual_target) {
    if (address.empty() || manual_target) {
        return;
    }
    std::lock_guard<std::mutex> lock(outbound_reconnect_targets_mutex_);
    const auto it = outbound_reconnect_targets_.find(address);
    if (it == outbound_reconnect_targets_.end() || it->second->manual) {
        return;
    }
    ++it->second->consecutive_failures;
    if (it->second->consecutive_failures >= kMaxConsecutiveReconnectFailures) {
        outbound_reconnect_targets_lru_.erase(it->second);
        outbound_reconnect_targets_.erase(it);
    }
}

std::vector<std::string> Node::snapshot_outbound_reconnect_targets_(
    std::set<std::string>* manual_targets_out
) const {
    std::lock_guard<std::mutex> lock(outbound_reconnect_targets_mutex_);
    std::vector<std::string> targets;
    targets.reserve(outbound_reconnect_targets_lru_.size());
    for (const auto& entry : outbound_reconnect_targets_lru_) {
        targets.push_back(entry.address);
        if (manual_targets_out && entry.manual) {
            manual_targets_out->insert(entry.address);
        }
    }
    return targets;
}

std::vector<std::string> Node::get_default_seed_nodes() const {
    if (consensus::Params().get_network() == consensus::Network::LOADNET) {
        // Loadnet is intentionally local/manual and must never discover or
        // contact public mainnet/testnet peers.
        return {};
    }
    const bool use_testnet = (consensus::Params().network_id() == "degree-test");

    // 1. Пробуем DNS Seeds
    auto dns_addresses = geocoin::network::DNSResolver::resolve_seeds_with_port(
        geocoin::network::get_dns_seed_hostnames(use_testnet),
        use_testnet ? geocoin::network::DEFAULT_TESTNET_P2P_PORT : geocoin::network::DEFAULT_P2P_PORT
    );

    if (!dns_addresses.empty()) {
        if (detail::node_verbose_enabled()) {
            LogPrintf("Found %zu addresses from DNS seeds\n", dns_addresses.size());
        }
        return dns_addresses;
    }

    // 2. Если DNS не сработал, используем hardcoded seeds
#ifdef GEOCOIN_MACOS_ARM64
    auto seeds = detail::bootstrap_numeric_seeds(use_testnet);
#else
    std::vector<std::string> seeds = geocoin::network::get_hardcoded_seed_nodes(use_testnet);
#endif

    if (!seeds.empty()) {
        if (detail::node_verbose_enabled()) {
            LogPrintf("Using %zu hardcoded seed nodes\n", seeds.size());
        }
    } else {
        if (detail::node_verbose_enabled()) {
            LogPrintf("No seed nodes available\n");
        }
    }

    return seeds;
}

void Node::connection_loop() {
    if (detail::node_verbose_enabled()) {
        LogPrintf("Connection thread started\n");
    }

    const int self_check_port = p2p_server_ ? static_cast<int>(config_.p2p_port) : 0;
    const bool use_testnet = (consensus::Params().network_id() == "degree-test");
    const bool connect_only_mode = !config_.connect_nodes.empty();
    const PeerBootstrapPlan bootstrap_plan = build_peer_bootstrap_plan(
        config_,
        connect_only_mode,
        use_testnet
    );

    // Создаем/переиспользуем общий AddrMan (доступен и из обработчика ADDR).
    std::shared_ptr<geocoin::network::AddrMan> addrman;
    {
        std::lock_guard<std::mutex> lock(addrman_mutex_);
        if (!addrman_) {
            addrman_ = std::make_shared<geocoin::network::AddrMan>();
        }
        addrman = addrman_;
    }

    // Загружаем известные адреса из отдельной address-зоны.
    const std::filesystem::path addresses_dir = utils::path_from_utf8(config_.data_dir + "/addresses");
    std::filesystem::create_directories(addresses_dir);
    const auto peers_utf8 = (addresses_dir / "peers.dat").u8string();
    std::string peers_file(peers_utf8.begin(), peers_utf8.end());
    addrman->load(peers_file);
    if (detail::node_verbose_enabled()) {
        LogPrintf("Loaded %zu peer addresses from %s\n", addrman->size(), peers_file.c_str());
    }

#ifdef GEOCOIN_MACOS_ARM64
    if (!connect_only_mode) {
        // Older clients persisted the built-in DNS aliases alongside the same IPs.
        const int port = use_testnet ? network::DEFAULT_TESTNET_P2P_PORT : network::DEFAULT_P2P_PORT;
        for (const auto& host : network::get_dns_seed_hostnames(use_testnet)) {
            const auto endpoint = host + ":" + std::to_string(port);
            if (std::find(config_.seed_nodes.begin(), config_.seed_nodes.end(), endpoint) == config_.seed_nodes.end()) {
                addrman->remove(endpoint);
            }
        }
    }
#endif
    // Важно: peers.dat может содержать наши собственные адреса (после смены сети/VM/интерфейсов).
    // Такие адреса удаляем сразу, чтобы не тратить циклы на self-connection.
    {
        size_t removed_self = 0;
        for (const auto& addr : addrman->get_all()) {
            if (is_self_endpoint(addr, self_check_port)) {
                if (addrman->remove(addr)) {
                    removed_self++;
                }
            }
        }
        if (removed_self > 0 && detail::node_verbose_enabled()) {
            LogPrintf("Pruned %zu self addresses from AddrMan cache\n", removed_self);
        }
    }

    // Добавляем seed nodes из конфига (если указаны через -addnode)
    if (!connect_only_mode && !config_.seed_nodes.empty()) {
        if (detail::node_verbose_enabled()) {
            LogPrintf("Adding %zu seed nodes from config\n", config_.seed_nodes.size());
        }
        (void)add_bootstrap_endpoints(
            *addrman,
            config_.seed_nodes,
            "config",
            self_check_port,
            "Skipped self seed from config"
        );
    }

    // Публичные seed endpoints добавляем сразу, а не только после DNS-delay.
    // Иначе локальный fallback 127.0.0.1 делает AddrMan непустым и GUI может
    // ждать 11 секунд до первой реальной попытки подключения к сети.
    if (!connect_only_mode && config_.enable_auto_connect && !bootstrap_plan.default_seed_nodes.empty()) {
        if (detail::node_verbose_enabled()) {
            LogPrintf("Adding %zu default seed endpoints for fast bootstrap\n",
                      bootstrap_plan.default_seed_nodes.size());
        }
        (void)add_bootstrap_endpoints(
            *addrman,
            bootstrap_plan.default_seed_nodes,
            "default-seed",
            self_check_port,
            "Skipped self default seed"
        );
    }

    // Локальные fallback-узлы для сценария "две ноды на одном хосте".
    // Это делает запуск независимым от порядка старта (CLI/QT).
    if (!connect_only_mode) {
        (void)add_bootstrap_endpoints(
            *addrman,
            bootstrap_plan.local_seed_nodes,
            "local-seed",
            self_check_port,
            nullptr
        );
    }

    if (!connect_only_mode && self_check_port == 0) {
        addrman->add(
            std::string("127.0.0.1:") + std::to_string(consensus::Params().default_port()),
            "local-fallback"
        );
    }

    // Запускаем асинхронный DNS поток (как ThreadDNSAddressSeed в Bitcoin)
    std::atomic<bool> dns_thread_running{false};
    std::jthread dns_thread;

    if (config_.enable_auto_connect && !connect_only_mode) {
        dns_thread_running = true;
        dns_thread = std::jthread([this, addrman, &dns_thread_running, self_check_port](std::stop_token stop) {
            try {
                // Как в Bitcoin: headless может подождать, но Qt GUI задаёт
                // нулевую задержку, чтобы не висеть без публичных peers при старте.
                if (addrman->size() > 0 && config_.dns_seed_delay_ms > 0) {
                    if (detail::node_verbose_enabled()) {
                        LogPrintf("DNS: Waiting %u ms to check if peers are available...\n",
                                  static_cast<unsigned>(config_.dns_seed_delay_ms));
                    }

                    const uint32_t delay_ms = config_.dns_seed_delay_ms;
                    for (uint32_t waited_ms = 0; waited_ms < delay_ms && dns_thread_running && !stop.stop_requested(); waited_ms += 100) {
                        const uint32_t step_ms = std::min<uint32_t>(100, delay_ms - waited_ms);
                        std::this_thread::sleep_for(std::chrono::milliseconds(step_ms));
                    }

                    if (!dns_thread_running || stop.stop_requested()) {
                        return;  // Поток остановлен
                    }

                    // Проверяем количество подключенных пиров (как в Bitcoin: if (vNodes.size() >= 2))
                    auto peer_stats = peer_manager_->get_stats();
                    if (peer_stats.connected_peers >= 2) {
                        if (detail::node_verbose_enabled()) {
                            LogPrintf("P2P peers available (%zu). Skipped DNS seeding.\n", peer_stats.connected_peers);
                        }
                        dns_thread_running = false;
                        return;
                    }
                } else if (addrman->size() > 0 && detail::node_verbose_enabled()) {
                    LogPrintf("DNS: Fast bootstrap enabled, skipping initial DNS delay.\n");
                }

                if (detail::node_verbose_enabled()) {
                    LogPrintf("Loading addresses from DNS seeds (could take a while)...\n");
                }

                // Получаем DNS адреса (уже разрешены)
                std::vector<std::string> dns_seeds = get_default_seed_nodes();

                if (!dns_seeds.empty()) {
                    size_t total_found = 0;
                    for (const auto& addr : dns_seeds) {
                        if (!dns_thread_running || stop.stop_requested()) {
                            break;  // Поток остановлен
                        }
                        if (is_self_endpoint(addr, self_check_port)) {
                            continue;
                        }
                        addrman->add(addr, "dnsseed");
                        total_found++;
                    }

                    if (detail::node_verbose_enabled()) {
                        LogPrintf("%zu addresses found from DNS seeds\n", total_found);
                    }
                }

            } catch (const std::exception& error) {
                GEO_LOG_ERROR("node", "DNS discovery failed: " << error.what());
            } catch (...) {
                GEO_LOG_ERROR("node", "DNS discovery failed");
            }
            dns_thread_running = false;
        });
    }

    if (detail::node_verbose_enabled()) {
        if (connect_only_mode) {
            LogPrintf("Connect-only mode with %zu persistent targets\n", config_.connect_nodes.size());
        } else {
            LogPrintf("AddrMan has %zu addresses available\n", addrman->size());
        }
    }

    if (!connect_only_mode && addrman->size() == 0 && config_.seed_nodes.empty()) {
        LogPrintf("⚠️  No peer addresses available!\n");
        LogPrintf("   Add nodes via <data-dir>/geocoin.conf (addnode=<ip:port>)\n");
        LogPrintf("   or check DNS/default seed availability.\n");
    }

    // Базовые приоритетные цели: addnode/default seeds/local fallback.
    // Runtime reconnect targets добавляются ниже в каждом цикле.
    const std::vector<std::string>& base_priority_targets = bootstrap_plan.base_priority_targets;

    // Главный цикл подключений (как ThreadOpenConnections в Bitcoin)
    const auto connection_loop_started = std::chrono::steady_clock::now();
    auto last_addrman_save = connection_loop_started;
    bool first_outbound_logged = false;
    while (connection_thread_running_) {
        std::vector<std::string> priority_targets = base_priority_targets;
        std::set<std::string> manual_targets(config_.connect_nodes.begin(), config_.connect_nodes.end());
        manual_targets.insert(config_.seed_nodes.begin(), config_.seed_nodes.end());
        if (!connect_only_mode) {
            const auto reconnect_targets = snapshot_outbound_reconnect_targets_(&manual_targets);
            const auto added_nodes = peer_manager_->get_added_nodes();
            manual_targets.insert(added_nodes.begin(), added_nodes.end());
            append_runtime_priority_targets(
                priority_targets,
                added_nodes,
                reconnect_targets
            );
        }

        // Проверяем количество исходящих подключений
        auto peer_stats = peer_manager_->get_stats();
        size_t outbound = peer_stats.outbound_peers;
        const bool addrman_has_candidates = !connect_only_mode && addrman->size() > 0;
        const OutboundSlotBudget slot_budget = compute_outbound_slot_budget(
            connect_only_mode,
            priority_targets.size(),
            config_.max_outbound_peers,
            addrman_has_candidates
        );
        const size_t target_outbound = slot_budget.target_outbound;

        // Сначала пробуем приоритетные цели. Автоматические seed/reconnect цели
        // ограничены automatic_priority_slot_limit (до 4), оставляя слоты под
        // разнообразные AddrMan-пиры из разных подсетей.
        if (outbound < target_outbound) {
            for (const auto& target : priority_targets) {
                if (!connection_thread_running_) {
                    break;
                }
                if (is_self_endpoint(target, self_check_port)) {
                    continue;
                }
                auto existing = peer_manager_->get_peer(target);
                if (existing && existing->is_connected()) {
                    continue;
                }
                const bool manual_target = connect_only_mode || manual_targets.count(target) > 0;
                if (!manual_target && outbound >= slot_budget.automatic_priority_slot_limit) {
                    continue;
                }
                if (!peer_manager_->should_try_outbound(target, manual_target)) {
                    continue;
                }
                const bool success = peer_manager_->add_outbound_peer(target, private_key_, manual_target);
                if (success && !connect_only_mode) {
                    addrman->add(target, "outbound");
                    addrman->good(target);
                    record_outbound_reconnect_target_(target, manual_target);
                } else if (!success && !connect_only_mode) {
                    record_outbound_reconnect_failure_(target, manual_target);
                }
                if (success && !first_outbound_logged) {
                    first_outbound_logged = true;
                    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - connection_loop_started
                    ).count();
                    GEO_LOG_INFO("node", "First outbound peer connected after " << elapsed_ms
                        << " ms: " << target);
                }
                peer_stats = peer_manager_->get_stats();
                outbound = peer_stats.outbound_peers;
                if (outbound >= target_outbound) {
                    break;
                }
            }
        }

        // A TCP attempt already in progress may finish on its timeout. Do not
        // start any more targets or AddrMan fallback work after cancellation.
        if (!connection_thread_running_) {
            break;
        }

        if (!connect_only_mode && outbound < target_outbound && addrman->size() > 0) {
            // Every branch below falls through to the periodic save and the
            // sleep at the end of the cycle. An earlier version used `continue`
            // here, which turned a backed-off or self endpoint into a busy loop
            // and, worse, charged AddrMan one failed attempt per spin so the
            // endpoint became "terrible" after a single real failure.
            const auto excluded_netgroups = peer_manager_->get_outbound_netgroups();
            for (int selection = 0;
                 selection < kMaxAddrManSelectionsPerCycle && connection_thread_running_;
                 ++selection) {
                // Выбираем адрес для подключения, избегая уже занятых публичных подсетей (/16 v4, /32 v6).
                const std::string addr = addrman->select_avoiding_netgroups(excluded_netgroups);
                if (addr.empty()) {
                    break;
                }

                // Фильтр на случай если self-адресы попали в кэш после запуска.
                if (is_self_endpoint(addr, self_check_port)) {
                    addrman->remove(addr);
                    if (detail::node_verbose_enabled()) {
                        LogPrintf("Removed self address from AddrMan: %s\n", addr.c_str());
                    }
                    continue;
                }

                auto existing = peer_manager_->get_peer(addr);
                if (existing && existing->is_connected()) {
                    addrman->good(addr);
                    break;
                }

                if (!peer_manager_->should_try_outbound(addr, false)) {
                    // Outbound backoff or an attempt already in flight. This is
                    // not a connection failure: leave the AddrMan counters alone
                    // and look at another candidate.
                    if (detail::node_verbose_enabled()) {
                        LogPrintf("Skipping %s: outbound backoff active\n", addr.c_str());
                    }
                    continue;
                }

                if (detail::node_verbose_enabled()) {
                    LogPrintf("Attempting connection to %s (outbound: %zu/%zu)\n",
                        addr.c_str(), outbound, target_outbound);
                }

                // Пытаемся подключиться
                const bool success = peer_manager_->add_outbound_peer(addr, private_key_, false);

                // Отмечаем реальную попытку
                addrman->attempt(addr, success);

                if (success) {
                    record_outbound_reconnect_target_(addr, /*manual=*/false);
                    if (detail::node_verbose_enabled()) {
                        LogPrintf("Successfully connected to %s\n", addr.c_str());
                    }
                    if (!first_outbound_logged) {
                        first_outbound_logged = true;
                        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - connection_loop_started
                        ).count();
                        GEO_LOG_INFO("node", "First outbound peer connected after " << elapsed_ms
                            << " ms: " << addr);
                    }
                } else {
                    record_outbound_reconnect_failure_(addr, /*manual_target=*/false);
                    if (detail::node_verbose_enabled()) {
                        LogPrintf("Failed to connect to %s\n", addr.c_str());
                    }
                }
                // One real attempt per cycle keeps the previous pacing.
                break;
            }
        }

        // Сохраняем адреса каждые 15 минут
        auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::minutes>(now - last_addrman_save).count() >= 15) {
            if (!addrman->save(peers_file)) GEO_LOG_WARN("node", "Failed to save peer address book");
            last_addrman_save = now;
        }

        // Если пиров нет - пытаемся чаще, чтобы локальные инстансы находили друг друга быстро.
        const auto post_stats = peer_manager_->get_stats();
        const int sleep_ms = (post_stats.outbound_peers < target_outbound) ? 2000 : 30000;
        const int steps = std::max(1, sleep_ms / 500);
        for (int i = 0; i < steps && connection_thread_running_; i++) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }

    // Останавливаем DNS поток
    // ВАЖНО: join нужно делать по joinable(), а не по dns_thread_running.
    // dns_thread может сам завершиться и выставить dns_thread_running=false,
    // но при этом оставаться joinable => деструктор std::thread вызовет terminate.
    if (dns_thread.joinable()) {
        dns_thread_running = false;
        dns_thread.join();
    }

    // Сохраняем адреса при выходе
    if (!addrman->save(peers_file)) GEO_LOG_WARN("node", "Failed to save peer address book");

    if (detail::node_verbose_enabled()) {
        LogPrintf("Connection thread stopped\n");
    }
}


}  // namespace geocoin::node
