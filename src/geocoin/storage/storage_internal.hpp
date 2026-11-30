#pragma once

#include "geocoin/utils/logger.hpp"
#include "geocoin/utils/filesystem.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <memory>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include <rocksdb/db.h>
#include <rocksdb/options.h>
#include <rocksdb/cache.h>
#include <rocksdb/table.h>
#include <rocksdb/version.h>

namespace geocoin::storage::internal {

inline size_t mb_to_bytes(size_t mb) {
    constexpr size_t unit = 1024 * 1024;
    if (mb > (std::numeric_limits<size_t>::max)() / unit)
        throw std::invalid_argument("Database memory budget overflows byte size");
    return mb * unit;
}

inline std::string normalize_storage_value(std::string value) {
    value.erase(std::remove_if(value.begin(), value.end(), [](unsigned char ch) {
        return std::isspace(ch) != 0;
    }), value.end());
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

inline void apply_block_cache_options(rocksdb::Options& options, size_t cache_mb) {
    if (cache_mb == 0) {
        return;
    }

    rocksdb::BlockBasedTableOptions table_options;
    table_options.block_cache = rocksdb::NewLRUCache(mb_to_bytes(cache_mb));
    table_options.cache_index_and_filter_blocks = true;
    table_options.pin_l0_filter_and_index_blocks_in_cache = true;
    options.table_factory.reset(rocksdb::NewBlockBasedTableFactory(table_options));
}

inline std::filesystem::path backend_marker_path(const std::string& db_path) {
    return utils::path_from_utf8(db_path).replace_extension(".backend");
}

inline bool directory_has_data(const std::string& db_path) {
    std::error_code ec;
    const auto path = utils::path_from_utf8(db_path);
    if (!std::filesystem::exists(path, ec)) {
        return false;
    }
    if (!std::filesystem::is_directory(path, ec)) {
        return true;
    }
    return !std::filesystem::is_empty(path, ec);
}

inline bool ensure_backend_marker(
    const std::string& db_path,
    const char* backend,
    const char* storage_label
) {
    const auto marker = backend_marker_path(db_path);
    std::error_code ec;
    if (std::filesystem::exists(marker, ec)) {
        std::ifstream in(marker);
        std::string existing;
        std::getline(in, existing);
        existing = normalize_storage_value(existing);
        if (existing == backend) {
            return true;
        }
        GEO_LOG_ERROR(
            "storage",
            storage_label << " backend mismatch for " << db_path << ": marker says '"
            << existing << "', requested '" << backend << "'"
        );
        return false;
    }

    if (directory_has_data(db_path)) {
        GEO_LOG_ERROR(
            "storage",
            "Refusing to open existing unmarked " << storage_label << " at " << db_path
            << " as " << backend << ". Use a fresh data directory."
        );
        return false;
    }

    std::filesystem::create_directories(marker.parent_path(), ec);
    if (ec) {
        return false;
    }
    const auto tmp_marker = std::filesystem::path(marker.string() + ".tmp");
    {
        std::ofstream out(tmp_marker, std::ios::out | std::ios::binary | std::ios::trunc);
        out << backend << "\n";
        out.flush();
        if (!out.good()) {
            std::filesystem::remove(tmp_marker, ec);
            return false;
        }
    }
#ifndef _WIN32
    {
        const int fd = ::open(tmp_marker.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            (void)::fsync(fd);
            (void)::close(fd);
        }
    }
#endif
    std::filesystem::rename(tmp_marker, marker, ec);
    if (ec) {
        std::filesystem::remove(tmp_marker, ec);
        return false;
    }
#ifndef _WIN32
    {
        const auto parent = marker.parent_path();
        if (!parent.empty()) {
            const int dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) {
                (void)::fsync(dfd);
                (void)::close(dfd);
            }
        }
    }
#endif
    return true;
}

inline rocksdb::Status open_rocksdb(
    const rocksdb::Options& options,
    const std::string& path,
    std::unique_ptr<rocksdb::DB>& db
) {
#if defined(ROCKSDB_MAJOR) && ROCKSDB_MAJOR >= 11
    return rocksdb::DB::Open(options, utils::path_to_utf8(utils::path_from_utf8(path)), &db);
#else
    rocksdb::DB* db_raw = nullptr;
    rocksdb::Status status = rocksdb::DB::Open(options, utils::path_to_utf8(utils::path_from_utf8(path)), &db_raw);
    if (status.ok()) {
        db.reset(db_raw);
    }
    return status;
#endif
}

inline rocksdb::Status open_rocksdb_with_column_families(
    const rocksdb::DBOptions& options,
    const std::string& path,
    const std::vector<rocksdb::ColumnFamilyDescriptor>& column_families,
    std::vector<rocksdb::ColumnFamilyHandle*>* handles,
    std::unique_ptr<rocksdb::DB>& db
) {
#if defined(ROCKSDB_MAJOR) && ROCKSDB_MAJOR >= 11
    return rocksdb::DB::Open(options, utils::path_to_utf8(utils::path_from_utf8(path)), column_families, handles, &db);
#else
    rocksdb::DB* db_raw = nullptr;
    rocksdb::Status status = rocksdb::DB::Open(options, utils::path_to_utf8(utils::path_from_utf8(path)), column_families, handles, &db_raw);
    if (status.ok()) {
        db.reset(db_raw);
    }
    return status;
#endif
}

} // namespace geocoin::storage::internal
