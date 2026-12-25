#include "geocoin/utils/config.hpp"
#include "geocoin/utils/filesystem.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <filesystem>
#include <stdexcept>
#include <system_error>

namespace geocoin::utils {

std::map<std::string, std::vector<std::string>> read_config_file(const std::string& config_path) {
    std::map<std::string, std::vector<std::string>> config;

    const std::filesystem::path fs_path = path_from_utf8(config_path);
    std::error_code ec;
    const std::filesystem::file_status status = std::filesystem::status(fs_path, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) {
        // Файл не найден - это нормально
        return config;
    }
    if (ec) {
        throw std::runtime_error("Failed to inspect config file '" + config_path + "': " + ec.message());
    }
    if (status.type() == std::filesystem::file_type::directory) {
        throw std::runtime_error("Config path is a directory: " + config_path);
    }

    std::ifstream file(fs_path);
    if (!file.is_open()) {
        throw std::runtime_error("Failed to open config file: " + config_path);
    }

    std::string line;
    int line_num = 0;

    while (std::getline(file, line)) {
        line_num++;

        // Убираем пробелы в начале и конце
        size_t start = line.find_first_not_of(" \t\r\n");
        if (start == std::string::npos) continue;  // Пустая строка

        size_t end = line.find_last_not_of(" \t\r\n");
        line = line.substr(start, end - start + 1);

        // Пропускаем комментарии
        if (line.empty() || line[0] == '#') continue;

        // Ищем '='
        size_t eq_pos = line.find('=');
        if (eq_pos == std::string::npos) {
            // Опция без значения (флаг)
            config[line].push_back("1");
            continue;
        }

        std::string key = line.substr(0, eq_pos);
        std::string value = line.substr(eq_pos + 1);

        // Убираем пробелы
        const size_t key_end = key.find_last_not_of(" \t");
        if (key_end == std::string::npos) {
            key.clear();
        } else {
            key.erase(key_end + 1);
        }
        const size_t val_start = value.find_first_not_of(" \t");
        if (val_start == std::string::npos) {
            value.clear();
        } else {
            value.erase(0, val_start);
        }

        if (!key.empty()) {
            config[key].push_back(value);
        }
    }

    if (file.bad()) {
        throw std::runtime_error("I/O error while reading config file: " + config_path);
    }

    return config;
}

} // namespace geocoin::utils
