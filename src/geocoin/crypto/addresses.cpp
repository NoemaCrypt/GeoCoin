#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace geocoin::crypto {

static constexpr std::string_view BASE58_ALPHABET =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Полная реализация Base58 encoding
std::string base58_encode(const bytes& data) {
    if (data.empty()) {
        return "";
    }
    if (data.size() > ((std::numeric_limits<size_t>::max)() - 100) / 138) {
        throw std::length_error("base58_encode input too large");
    }

    // Подсчитываем ведущие нули
    size_t leading_zeros = 0;
    for (size_t i = 0; i < data.size() && data[i] == 0; i++) {
        leading_zeros++;
    }

    // Выделяем буфер (максимальный размер: input_size * 138 / 100 + 1)
    size_t size = data.size() * 138 / 100 + 1;
    std::vector<uint8_t> b58(size);

    // Обрабатываем байты
    for (size_t i = 0; i < data.size(); i++) {
        uint32_t carry = data[i];

        // Применяем "b58 = b58 * 256 + carry"
        for (size_t j = size; j-- > 0; ) {
            carry += 256u * b58[j];
            b58[j] = static_cast<uint8_t>(carry % 58u);
            carry /= 58u;
        }
    }

    // Пропускаем ведущие нули в результате
    size_t start = 0;
    while (start < size && b58[start] == 0) {
        start++;
    }

    // Конвертируем в строку
    std::string result;
    result.reserve(leading_zeros + (size - start));

    // Добавляем '1' для каждого ведущего нуля
    result.append(leading_zeros, '1');

    // Добавляем остальные символы
    for (size_t i = start; i < size; i++) {
        result.push_back(BASE58_ALPHABET[b58[i]]);
    }

    return result;
}

// Полная реализация Base58 decoding
bytes base58_decode(const std::string& encoded) {
    if (encoded.empty()) {
        return bytes();
    }
    if (encoded.size() > ((std::numeric_limits<size_t>::max)() - 1000) / 733) {
        return bytes();
    }

    // Подсчитываем ведущие '1'
    size_t leading_ones = 0;
    for (size_t i = 0; i < encoded.size() && encoded[i] == '1'; i++) {
        leading_ones++;
    }

    // Выделяем буфер
    size_t size = encoded.size() * 733 / 1000 + 1;
    std::vector<uint8_t> b256(size);

    // Обрабатываем символы
    for (size_t i = 0; i < encoded.size(); i++) {
        // Находим значение символа (string_view::find не считает '\0' валидным символом,
        // в отличие от C-функции strchr, которая возвращает указатель на терминатор).
        const size_t pos = BASE58_ALPHABET.find(encoded[i]);
        if (pos == std::string_view::npos) {
            return bytes(); // Невалидный символ
        }

        uint32_t carry = static_cast<uint32_t>(pos);

        // Применяем "b256 = b256 * 58 + carry"
        for (size_t j = size; j-- > 0; ) {
            carry += 58u * b256[j];
            b256[j] = static_cast<uint8_t>(carry % 256u);
            carry /= 256u;
        }
    }

    // Пропускаем ведущие нули
    size_t start = 0;
    while (start < size && b256[start] == 0) {
        start++;
    }

    // Создаем результат
    bytes result;
    result.reserve(leading_ones + (size - start));

    // Добавляем нули для ведущих '1'
    result.insert(result.end(), leading_ones, 0);

    // Добавляем остальные байты
    result.insert(result.end(), b256.begin() + start, b256.end());

    return result;
}

bool verify_address(const Address& address) {
    // Canonical 25-byte payload (version + HASH160 + checksum) encodes to at most 35 Base58 chars.
    // Enforce the upper bound before calling O(N^2) Base58 decode to prevent CPU DoS.
    constexpr size_t kMaxBase58PayloadLen = 35;
    const std::string_view raw(address.address);
    if (raw.size() < 4 || raw.size() > 4 + kMaxBase58PayloadLen) {
        return false;
    }

    bool is_multisig = false;
    std::string_view base58_view;

    // Проверяем мультиподпись адрес (GEOM)
    if (raw.starts_with("GEOM")) {
        is_multisig = true;
        base58_view = raw.substr(4);
    }
    // Проверяем обычный адрес (GEO)
    else if (raw.starts_with("GEO")) {
        base58_view = raw.substr(3);
    }
    else {
        return false;
    }

    if (base58_view.empty() || base58_view.size() > kMaxBase58PayloadLen) {
        return false;
    }

    const std::string base58_part(base58_view);

    // Декодируем Base58 и проверяем каноничность представления
    bytes decoded = base58_decode(base58_part);
    if (decoded.empty() || base58_encode(decoded) != base58_part) {
        return false;
    }

    // Адрес имеет единственное каноническое представление:
    // version(1) + HASH160(20) + checksum(4). Проверка только минимальной
    // длины позволяла подобрать корректный checksum для произвольного более
    // длинного payload и получить адрес, который никогда не создаёт кошелёк.
    if (decoded.size() != 25) {
        return false;
    }

    constexpr byte NORMAL_VERSION = 0x00;
    constexpr byte MULTISIG_VERSION = 0x05;
    const byte expected_version = is_multisig ? MULTISIG_VERSION : NORMAL_VERSION;
    if (decoded[0] != expected_version) {
        return false;
    }

    // Извлекаем checksum (последние 4 байта)
    bytes payload(decoded.begin(), decoded.end() - 4);
    bytes checksum(decoded.end() - 4, decoded.end());

    // Вычисляем ожидаемый checksum
    auto expected_checksum_hash = double_sha256(payload);
    bytes expected_checksum(expected_checksum_hash.begin(), expected_checksum_hash.begin() + 4);

    // Сравниваем checksums
    return checksum == expected_checksum;
}

} // namespace geocoin::crypto
