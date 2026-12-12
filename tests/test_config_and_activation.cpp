#include "geocoin/utils/activation_manifest.hpp"
#include "geocoin/utils/config.hpp"
#include "geocoin/utils/filesystem.hpp"
#include "geocoin/utils/logger.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {
void expect(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}
}

int main() {
    namespace fs = std::filesystem;
    using namespace geocoin::utils;

    const fs::path temp_dir = fs::temp_directory_path() / "geocoin-config-activation-test";

    try {
        fs::remove_all(temp_dir);
        fs::create_directories(temp_dir);

        const fs::path config_path = temp_dir / "geocoin.conf";
        {
            std::ofstream out(config_path);
            out << "# test config\n";
            out << "addnode=1.2.3.4:3030\n";
            out << "addnode=5.6.7.8:3030\n";
            out << "no-auto-connect=1\n";
            out << "archive\n";
            out << "activation-manifest=custom-activation.json\n";
        }

        const auto config = read_config_file(config_path.string());
        expect(config.count("addnode") == 1, "missing addnode entries");
        expect(config.at("addnode").size() == 2, "unexpected addnode count");
        expect(config.at("no-auto-connect").size() == 1, "missing no-auto-connect");
        expect(config.at("archive").front() == "1", "flag-only config entry defaults to one");
        expect(config.at("activation-manifest").front() == "custom-activation.json", "activation-manifest mismatch");
        const auto missing_config = read_config_file((temp_dir / "missing.conf").string());
        expect(missing_config.empty(), "missing config file returns empty map");

        ActivationManifest test_manifest = ActivationManifest::fully_enabled_for_tests("degree");
        const fs::path manifest_path = temp_dir / "custom-activation.json";
        expect(write_activation_manifest(manifest_path.string(), test_manifest), "failed to write manifest");

        const ActivationManifest loaded = read_activation_manifest(manifest_path.string());
        expect(loaded.network == "degree", "loaded manifest network mismatch");
        expect(loaded.is_delegation_active(0), "delegation should be enabled in test manifest");
        expect(loaded.is_nft_active(0), "nft should be enabled in test manifest");
        expect(loaded.external_audit_signed_off, "test manifest should mark audit signed off");

        const fs::path generated_path = temp_dir / "generated-production.json";
        const ActivationManifest generated = ensure_activation_manifest(generated_path.string(), "degree-test", true);
        expect(fs::exists(generated_path), "ensure_activation_manifest did not create file");
        expect(generated.network == "degree-test", "generated manifest network mismatch");
        expect(!generated.is_delegation_active(0), "production defaults must keep delegation disabled");
        expect(generated.is_standard_multisig_active(0), "standard multisig should remain enabled");
        expect(generated.is_sidechain_active(0), "sidechain should remain enabled by default");
        expect(generated.to_json_string().find("\"sidechain\"") != std::string::npos,
               "manifest json should serialize the sidechain feature");
        expect(loaded.is_sidechain_active(0), "test manifest should keep sidechain enabled");
        expect(generated.to_json_string().find("\"manifest_version\"") != std::string::npos, "manifest json missing version");

        const fs::path legacy_path = temp_dir / "legacy-no-sidechain.json";
        {
            std::ofstream out(legacy_path);
            out << R"({
              "manifest_version": 1,
              "network": "degree",
              "profile": "production",
              "external_audit": {"required": true, "signed_off": false},
              "features": {
                "standard_multisig": {"enabled": true, "activation_height": 0}
              }
            })";
        }
        const ActivationManifest legacy = read_activation_manifest(legacy_path.string());
        expect(legacy.is_sidechain_active(0), "missing sidechain feature defaults to enabled");

        const fs::path disabled_path = temp_dir / "sidechain-disabled.json";
        {
            std::ofstream out(disabled_path);
            out << R"({
              "manifest_version": 1,
              "network": "degree",
              "profile": "production",
              "external_audit": {"required": true, "signed_off": false},
              "features": {
                "standard_multisig": {"enabled": true, "activation_height": 0},
                "sidechain": {"enabled": false, "activation_height": 0}
              }
            })";
        }
        const ActivationManifest disabled = read_activation_manifest(disabled_path.string());
        expect(!disabled.is_sidechain_active(0), "sidechain can be disabled via manifest");

        ActivationManifest gated = ActivationManifest::production_defaults("degree");
        gated.delegation = FeatureActivation{true, 0};
        expect(!gated.is_external_audit_gate_open(), "audit gate should be closed by default");
        expect(!gated.is_security_gate_open(), "security gate should be closed by default");
        expect(!gated.is_delegation_active(0), "delegation must stay inactive while audit gate is closed");

        bool threw = false;
        try {
            gated.validate_or_throw();
        } catch (...) {
            threw = true;
        }
        expect(threw, "validate_or_throw must reject risky features without audit sign-off");

        ActivationManifest internal_ok = ActivationManifest::production_defaults("degree");
        internal_ok.delegation = FeatureActivation{true, 0};
        internal_ok.internal_signoff_signed_off = true;
        internal_ok.internal_signers = {"dev_alice", "dev_bob"};
        internal_ok.internal_audited_commit = "deadbeef";
        internal_ok.internal_signed_at_utc = "2026-03-31T10:00:00Z";
        expect(internal_ok.is_internal_signoff_valid(), "internal dual-signoff should be valid");
        expect(internal_ok.is_security_gate_open(), "security gate should open with valid internal dual-signoff");
        expect(internal_ok.is_delegation_active(0), "delegation should be active with valid internal dual-signoff");
        internal_ok.validate_or_throw();

        // F-NODE-11: read_config_file throws on directory and unreadable file (while missing returns empty).
        {
            bool dir_threw = false;
            try {
                (void)read_config_file(temp_dir.string());
            } catch (const std::runtime_error&) {
                dir_threw = true;
            }
            expect(dir_threw, "read_config_file must throw when path is a directory");

#if !defined(_WIN32)
            if (::geteuid() != 0) {
                const fs::path unreadable = temp_dir / "unreadable.conf";
                {
                    std::ofstream out(unreadable);
                    out << "archive=1\n";
                }
                expect(::chmod(unreadable.c_str(), 0000) == 0, "chmod unreadable config");
                bool unreadable_threw = false;
                try {
                    (void)read_config_file(unreadable.string());
                } catch (const std::runtime_error&) {
                    unreadable_threw = true;
                }
                (void)::chmod(unreadable.c_str(), 0600);
                expect(unreadable_threw, "read_config_file must throw on unreadable config file");
            }
#endif
        }

        // F-NODE-11: ActivationManifest rejects unsupported manifest_version and empty network,
        // and ensure_activation_manifest enforces exact network match and UTF-8 paths.
        {
            ActivationManifest bad_version = ActivationManifest::production_defaults("degree");
            bad_version.manifest_version = 2;
            bool version_threw = false;
            try {
                bad_version.validate_or_throw();
            } catch (const std::runtime_error&) {
                version_threw = true;
            }
            expect(version_threw, "validate_or_throw rejects manifest_version != 1");

            ActivationManifest empty_net = ActivationManifest::production_defaults("");
            bool empty_net_threw = false;
            try {
                empty_net.validate_or_throw();
            } catch (const std::runtime_error&) {
                empty_net_threw = true;
            }
            expect(empty_net_threw, "validate_or_throw rejects empty network");

            const fs::path bad_ver_path = temp_dir / "bad-version.json";
            {
                std::ofstream out(bad_ver_path);
                out << R"({"manifest_version": 99, "network": "degree"})";
            }
            bool read_bad_ver_threw = false;
            try {
                (void)read_activation_manifest(bad_ver_path.string());
            } catch (const std::runtime_error&) {
                read_bad_ver_threw = true;
            }
            expect(read_bad_ver_threw, "read_activation_manifest rejects unsupported manifest_version");

            const fs::path empty_net_path = temp_dir / "empty-network.json";
            {
                std::ofstream out(empty_net_path);
                out << R"({"manifest_version": 1, "network": ""})";
            }
            bool ensure_empty_net_threw = false;
            try {
                (void)ensure_activation_manifest(empty_net_path.string(), "degree", false);
            } catch (const std::runtime_error&) {
                ensure_empty_net_threw = true;
            }
            expect(ensure_empty_net_threw, "ensure_activation_manifest rejects empty network in file");

            bool mismatch_threw = false;
            try {
                (void)ensure_activation_manifest(generated_path.string(), "degree", false);
            } catch (const std::runtime_error&) {
                mismatch_threw = true;
            }
            expect(mismatch_threw, "ensure_activation_manifest rejects mismatched network");

            // UTF-8 path roundtrip for activation manifest and logger.
            const std::string utf8_manifest_path = path_to_utf8(
                temp_dir / path_from_utf8("\xD1\x82\xD0\xB5\xD1\x81\xD1\x82-\xD0\xBC\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x84\xD0\xB5\xD1\x81\xD1\x82.json"));
            const ActivationManifest utf8_manifest = ensure_activation_manifest(utf8_manifest_path, "degree", true);
            expect(utf8_manifest.network == "degree", "UTF-8 activation manifest creation succeeds");
            const ActivationManifest utf8_reloaded = ensure_activation_manifest(utf8_manifest_path, "degree", false);
            expect(utf8_reloaded.network == "degree", "UTF-8 activation manifest reload succeeds");

            struct LoggerResetGuard {
                ~LoggerResetGuard() {
                    (void)Logger::instance().set_output_file("");
                }
            } logger_reset_guard;
            const std::string utf8_log_path = path_to_utf8(
                temp_dir / path_from_utf8("\xD1\x82\xD0\xB5\xD1\x81\xD1\x82-\xD0\xBB\xD0\xBE\xD0\xB3.log"));
            expect(Logger::instance().set_output_file(utf8_log_path), "Logger opens UTF-8 log path");
        }

        fs::remove_all(temp_dir);
        std::cout << "test_config_and_activation: ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_config_and_activation failed: " << e.what() << "\n";
        std::error_code ec;
        fs::remove_all(temp_dir, ec);
        return 1;
    }
}
