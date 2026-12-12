#pragma once

#include <cstddef>
#include <openssl/crypto.h>

namespace geocoin::utils {

/** Overwrite a contiguous mutable container in place without changing its size. */
template <typename Container>
void secure_zero_container(Container& value) noexcept
{
    if (!value.empty()) {
        using Element = typename Container::value_type;
        OPENSSL_cleanse(value.data(), value.size() * sizeof(Element));
    }
}

/** Overwrite and clear a contiguous mutable container. */
template <typename Container>
void cleanse_container(Container& value) noexcept
{
    secure_zero_container(value);
    value.clear();
}

/** Overwrite, clear, and shrink a contiguous mutable container. */
template <typename Container>
void secure_clear_and_shrink(Container& c) noexcept
{
    secure_zero_container(c);
    c.clear();
    try {
        c.shrink_to_fit();
    } catch (...) {
    }
}

/** Scope guard for passwords, private keys, and other contiguous secrets. */
template <typename Container>
class ScopedContainerCleanser final
{
public:
    explicit ScopedContainerCleanser(Container& value) noexcept : value_(value) {}
    ~ScopedContainerCleanser() { cleanse_container(value_); }

    ScopedContainerCleanser(const ScopedContainerCleanser&) = delete;
    ScopedContainerCleanser& operator=(const ScopedContainerCleanser&) = delete;
    ScopedContainerCleanser(ScopedContainerCleanser&&) = delete;
    ScopedContainerCleanser& operator=(ScopedContainerCleanser&&) = delete;

private:
    Container& value_;
};

} // namespace geocoin::utils
