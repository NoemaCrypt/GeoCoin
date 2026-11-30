#pragma once

#include "geocoin/types.hpp"

namespace geocoin::crypto::falcon512 {

// Кэшируемая в оперативной памяти расширенная пара ключей Falcon-512.
// Выводится детерминированно из 32-байтового seed через CLEAN-реализацию
// (целочисленная эмуляция fpr для 100% кросс-архитектурной совместимости).
// Никогда не сериализуется на диск и затирается через OPENSSL_cleanse при уничтожении.
struct ExpandedKeyPair {
    bytes public_key;
    secure_bytes secret_key;

    ExpandedKeyPair() = default;
    ~ExpandedKeyPair();
    ExpandedKeyPair(const ExpandedKeyPair&) = delete;
    ExpandedKeyPair& operator=(const ExpandedKeyPair&) = delete;
    ExpandedKeyPair(ExpandedKeyPair&&) noexcept = default;
    ExpandedKeyPair& operator=(ExpandedKeyPair&&) noexcept = default;

    bool valid() const noexcept;
    void clear() noexcept;
};

// Возвращает true, если в этой сборке подключен реальный backend Falcon-512.
bool available();

// Возвращает true, если в текущем рантайме активен AVX2-ускоренный путь sign/verify.
bool avx2_enabled();

// Детерминированно расширяет 32-байтовый seed в пару ключей Falcon-512 (CLEAN keygen).
bool expand_keypair_from_seed32(
    const bytes& private_key_seed,
    ExpandedKeyPair& out_keypair
);

// Подписывает 32-байтовый дайджест с использованием уже расширенного секретного ключа
// без повторного запуска PQCLEAN_FALCON512_CLEAN_keygen.
bool sign_digest32_with_expanded(
    const Hash256& msg32,
    const ExpandedKeyPair& keypair,
    bytes& out_signature
);

// Подписывает 32-байтовый дайджест сообщения.
// private_key_seed должен быть длиной 32 байта.
bool sign_digest32(
    const Hash256& msg32,
    const bytes& private_key_seed,
    bytes& out_public_key,
    bytes& out_signature
);

// Детерминированно получает Falcon public key из 32-байтового seed.
bool public_key_from_seed32(
    const bytes& private_key_seed,
    bytes& out_public_key
);

// Проверяет подпись 32-байтового дайджеста сообщения.
// По умолчанию требует каноническое (минимальное) кодирование подписи Falcon-512.
// require_canonical = false разрешён ТОЛЬКО для проверки исторических блоков
// ниже transaction_hardening_activation_height().
bool verify_digest32(
    const Hash256& msg32,
    const bytes& public_key,
    const bytes& signature,
    bool require_canonical = true
);

// Явные CLEAN-обёртки для кросс-валидации CLEAN vs AVX2 в тестах.
bool sign_digest32_clean(
    const Hash256& msg32,
    const ExpandedKeyPair& keypair,
    bytes& out_signature
);
bool verify_digest32_clean(
    const Hash256& msg32,
    const bytes& public_key,
    const bytes& signature,
    bool require_canonical = true
);

// Возвращает true, если подпись закодирована минимально: декодер Falcon
// потребляет все байты сжатой части. Вариант, дополненный нулями до 666 байт,
// проходит сырой декодер PQClean, но меняет байты подписи (и txid).
bool is_canonical_signature_encoding(const bytes& signature);

} // namespace geocoin::crypto::falcon512
