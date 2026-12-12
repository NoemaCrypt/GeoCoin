#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <new>
#include <vector>

#include <openssl/crypto.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace geocoin::utils::locked_memory {

namespace detail {

struct FreeBlock {
    std::size_t size = 0;
    FreeBlock* next = nullptr;
};

constexpr std::size_t kDefaultChunkSize = 64u * 1024u;
constexpr std::size_t kBaseAlign =
    alignof(std::max_align_t) >= alignof(FreeBlock)
        ? alignof(std::max_align_t)
        : alignof(FreeBlock);
constexpr std::size_t kMinAlignment =
    kBaseAlign >= sizeof(FreeBlock) ? kBaseAlign : sizeof(FreeBlock);

static_assert((kMinAlignment & (kMinAlignment - 1u)) == 0u,
              "kMinAlignment must be a power of two");
static_assert(kMinAlignment >= sizeof(FreeBlock),
              "kMinAlignment must fit FreeBlock");
static_assert(kMinAlignment >= alignof(FreeBlock),
              "kMinAlignment must satisfy FreeBlock alignment");

inline bool checked_align_up(std::size_t value, std::size_t alignment, std::size_t& out) noexcept {
    const std::size_t mask = alignment - 1u;
    if (value > (std::numeric_limits<std::size_t>::max)() - mask) {
        return false;
    }
    out = (value + mask) & ~mask;
    return true;
}

inline std::size_t query_page_size() noexcept {
#if defined(_WIN32)
    SYSTEM_INFO info{};
    ::GetSystemInfo(&info);
    if (info.dwPageSize >= 4096u && (info.dwPageSize & (info.dwPageSize - 1u)) == 0u) {
        return static_cast<std::size_t>(info.dwPageSize);
    }
    return 4096u;
#elif defined(__unix__) || defined(__APPLE__)
    const long page = ::sysconf(_SC_PAGESIZE);
    if (page >= 4096L) {
        const std::size_t ps = static_cast<std::size_t>(page);
        if ((ps & (ps - 1u)) == 0u) {
            return ps;
        }
    }
    return 4096u;
#else
    return 4096u;
#endif
}

inline void* os_alloc_pages(std::size_t size, bool& locked_out) noexcept {
    locked_out = false;
#if defined(_WIN32)
    void* ptr = ::VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ptr == nullptr) {
        return nullptr;
    }
    locked_out = (::VirtualLock(ptr, size) != 0);
    return ptr;
#elif defined(__unix__) || defined(__APPLE__)
#if defined(MAP_ANONYMOUS)
    constexpr int kMapFlags = MAP_PRIVATE | MAP_ANONYMOUS;
#else
    constexpr int kMapFlags = MAP_PRIVATE | MAP_ANON;
#endif
    void* ptr = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, kMapFlags, -1, 0);
    if (ptr == MAP_FAILED) {
        return nullptr;
    }
#if defined(__linux__) && defined(MADV_DONTDUMP)
    (void)::madvise(ptr, size, MADV_DONTDUMP);
#endif
    locked_out = (::mlock(ptr, size) == 0);
    return ptr;
#else
    void* ptr = ::operator new(size, std::nothrow);
    return ptr;
#endif
}

inline void os_free_pages(void* ptr, std::size_t size, bool locked) noexcept {
    if (ptr == nullptr) {
        return;
    }
#if defined(_WIN32)
    if (locked) {
        (void)::VirtualUnlock(ptr, size);
    }
    (void)::VirtualFree(ptr, 0, MEM_RELEASE);
#elif defined(__unix__) || defined(__APPLE__)
    if (locked) {
        (void)::munlock(ptr, size);
    }
    (void)::munmap(ptr, size);
#else
    (void)size;
    (void)locked;
    ::operator delete(ptr);
#endif
}

class LockedMemoryPool final {
public:
    LockedMemoryPool() noexcept : page_size_(query_page_size()) {
        std::size_t cs = kDefaultChunkSize;
        if (!checked_align_up(kDefaultChunkSize, page_size_, cs)) {
            cs = page_size_;
        }
        chunk_size_ = cs;
        oversized_threshold_ = chunk_size_ / 2u;
    }

    LockedMemoryPool(const LockedMemoryPool&) = delete;
    LockedMemoryPool& operator=(const LockedMemoryPool&) = delete;

    void* allocate(std::size_t bytes, std::size_t alignment) {
        if (bytes == 0u) {
            return nullptr;
        }
        if (alignment == 0u || (alignment & (alignment - 1u)) != 0u) {
            throw std::bad_alloc();
        }
        const std::size_t effective_align =
            alignment > kMinAlignment ? alignment : kMinAlignment;
        if (effective_align > page_size_) {
            throw std::bad_alloc();
        }

        if (bytes > oversized_threshold_) {
            return allocate_oversized(bytes);
        }

        std::size_t alloc_size = 0u;
        if (!checked_align_up(bytes, kMinAlignment, alloc_size)) {
            throw std::bad_alloc();
        }

        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& chunk : chunks_) {
            if (void* ptr = try_allocate_from_chunk(chunk, alloc_size, effective_align)) {
                return ptr;
            }
        }

        Chunk new_chunk = create_chunk();
        try {
            chunks_.push_back(new_chunk);
        } catch (...) {
            OPENSSL_cleanse(new_chunk.base, new_chunk.size);
            os_free_pages(new_chunk.base, new_chunk.size, new_chunk.locked);
            throw;
        }

        void* ptr = try_allocate_from_chunk(chunks_.back(), alloc_size, effective_align);
        if (ptr == nullptr) {
            throw std::bad_alloc();
        }
        return ptr;
    }

    void deallocate(void* ptr, std::size_t bytes) noexcept {
        if (ptr == nullptr) {
            return;
        }
        if (bytes > 0u) {
            OPENSSL_cleanse(ptr, bytes);
        }

        void* release_ptr = nullptr;
        std::size_t release_size = 0u;
        bool release_locked = false;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto* raw = static_cast<std::uint8_t*>(ptr);
            const std::uintptr_t raw_addr = reinterpret_cast<std::uintptr_t>(raw);

            for (std::size_t i = 0u; i < chunks_.size(); ++i) {
                Chunk& chunk = chunks_[i];
                const std::uintptr_t base_addr = reinterpret_cast<std::uintptr_t>(chunk.base);
                if (raw_addr >= base_addr && raw_addr - base_addr < chunk.size) {
                    std::size_t alloc_size = 0u;
                    if (bytes == 0u || !checked_align_up(bytes, kMinAlignment, alloc_size)) {
                        return;
                    }
                    if (alloc_size > bytes) {
                        OPENSSL_cleanse(raw + bytes, alloc_size - bytes);
                    }
                    return_to_chunk_freelist(chunk, raw, alloc_size);
                    if (chunk.live_allocations > 0u) {
                        --chunk.live_allocations;
                    }
                    // Keep at least one warm chunk locked; never unlock a chunk
                    // that still holds any surviving sibling allocations.
                    if (chunk.live_allocations == 0u && chunks_.size() > 1u) {
                        release_ptr = chunk.base;
                        release_size = chunk.size;
                        release_locked = chunk.locked;
                        OPENSSL_cleanse(chunk.base, chunk.size);
                        chunks_[i] = chunks_.back();
                        chunks_.pop_back();
                    }
                    break;
                }
            }

            if (release_ptr == nullptr) {
                for (std::size_t i = 0u; i < oversized_.size(); ++i) {
                    if (oversized_[i].ptr == ptr) {
                        release_ptr = oversized_[i].ptr;
                        release_size = oversized_[i].mapped_size;
                        release_locked = oversized_[i].locked;
                        oversized_[i] = oversized_.back();
                        oversized_.pop_back();
                        break;
                    }
                }
            }
        }

        if (release_ptr != nullptr) {
            os_free_pages(release_ptr, release_size, release_locked);
        }
    }

    struct Stats {
        std::size_t chunk_count = 0u;
        std::size_t live_pooled_allocations = 0u;
        std::size_t live_oversized_allocations = 0u;
        std::size_t chunk_size = 0u;
        std::size_t page_size = 0u;
    };

    Stats stats() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        Stats out{};
        out.chunk_count = chunks_.size();
        out.live_oversized_allocations = oversized_.size();
        out.chunk_size = chunk_size_;
        out.page_size = page_size_;
        for (const auto& chunk : chunks_) {
            out.live_pooled_allocations += chunk.live_allocations;
        }
        return out;
    }

private:
    struct Chunk {
        std::uint8_t* base = nullptr;
        std::size_t size = 0u;
        bool locked = false;
        FreeBlock* free_list = nullptr;
        std::size_t live_allocations = 0u;
    };

    struct OversizedAllocation {
        void* ptr = nullptr;
        std::size_t mapped_size = 0u;
        bool locked = false;
    };

    Chunk create_chunk() {
        bool locked = false;
        void* raw = os_alloc_pages(chunk_size_, locked);
        if (raw == nullptr) {
            throw std::bad_alloc();
        }
        Chunk chunk{};
        chunk.base = static_cast<std::uint8_t*>(raw);
        chunk.size = chunk_size_;
        chunk.locked = locked;
        chunk.free_list = ::new (raw) FreeBlock{chunk_size_, nullptr};
        chunk.live_allocations = 0u;
        return chunk;
    }

    void* allocate_oversized(std::size_t bytes) {
        std::size_t mapped_size = 0u;
        if (!checked_align_up(bytes, page_size_, mapped_size)) {
            throw std::bad_alloc();
        }
        bool locked = false;
        void* ptr = os_alloc_pages(mapped_size, locked);
        if (ptr == nullptr) {
            throw std::bad_alloc();
        }
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            oversized_.push_back(OversizedAllocation{ptr, mapped_size, locked});
        } catch (...) {
            os_free_pages(ptr, mapped_size, locked);
            throw;
        }
        return ptr;
    }

    static void* try_allocate_from_chunk(
        Chunk& chunk,
        std::size_t alloc_size,
        std::size_t alignment
    ) noexcept {
        FreeBlock** prev_link = &chunk.free_list;
        FreeBlock* curr = chunk.free_list;
        while (curr != nullptr) {
            const std::uintptr_t blk_addr = reinterpret_cast<std::uintptr_t>(curr);
            const std::size_t mask = alignment - 1u;
            const std::uintptr_t aligned_addr = (blk_addr + mask) & ~mask;
            const std::size_t prefix = static_cast<std::size_t>(aligned_addr - blk_addr);

            if (curr->size >= prefix && (curr->size - prefix) >= alloc_size) {
                const std::size_t suffix = curr->size - prefix - alloc_size;
                FreeBlock* const next_blk = curr->next;
                auto* const aligned_ptr = reinterpret_cast<std::uint8_t*>(aligned_addr);

                FreeBlock* suffix_blk = nullptr;
                if (suffix > 0u) {
                    suffix_blk = ::new (aligned_ptr + alloc_size) FreeBlock{suffix, next_blk};
                }

                if (prefix > 0u) {
                    curr->size = prefix;
                    curr->next = (suffix_blk != nullptr) ? suffix_blk : next_blk;
                } else {
                    *prev_link = (suffix_blk != nullptr) ? suffix_blk : next_blk;
                    std::memset(aligned_ptr, 0, sizeof(FreeBlock));
                }

                ++chunk.live_allocations;
                return aligned_ptr;
            }

            prev_link = &curr->next;
            curr = curr->next;
        }
        return nullptr;
    }

    static void return_to_chunk_freelist(
        Chunk& chunk,
        std::uint8_t* raw,
        std::size_t alloc_size
    ) noexcept {
        FreeBlock* prev = nullptr;
        FreeBlock* curr = chunk.free_list;
        while (curr != nullptr && reinterpret_cast<std::uint8_t*>(curr) < raw) {
            prev = curr;
            curr = curr->next;
        }

        FreeBlock* node = ::new (raw) FreeBlock{alloc_size, curr};
        if (prev != nullptr) {
            prev->next = node;
        } else {
            chunk.free_list = node;
        }

        // Coalesce with next free block if immediately adjacent.
        if (curr != nullptr && raw + node->size == reinterpret_cast<std::uint8_t*>(curr)) {
            const std::size_t next_size = curr->size;
            FreeBlock* const after = curr->next;
            OPENSSL_cleanse(curr, sizeof(FreeBlock));
            node->size += next_size;
            node->next = after;
        }

        // Coalesce with previous free block if immediately adjacent.
        if (prev != nullptr &&
            reinterpret_cast<std::uint8_t*>(prev) + prev->size == raw) {
            const std::size_t node_size = node->size;
            FreeBlock* const after = node->next;
            OPENSSL_cleanse(node, sizeof(FreeBlock));
            prev->size += node_size;
            prev->next = after;
        }
    }

    mutable std::mutex mutex_;
    std::size_t page_size_ = 4096u;
    std::size_t chunk_size_ = kDefaultChunkSize;
    std::size_t oversized_threshold_ = kDefaultChunkSize / 2u;
    std::vector<Chunk> chunks_;
    std::vector<OversizedAllocation> oversized_;
};

// Immortal singleton: safe even when static/global secure_bytes objects are
// destroyed during late process teardown.
inline LockedMemoryPool& global_pool() {
    static LockedMemoryPool* const instance = new LockedMemoryPool();
    return *instance;
}

} // namespace detail

using PoolStats = detail::LockedMemoryPool::Stats;

inline void* allocate(std::size_t bytes, std::size_t alignment = alignof(std::max_align_t)) {
    return detail::global_pool().allocate(bytes, alignment);
}

inline void deallocate(void* ptr, std::size_t bytes) noexcept {
    detail::global_pool().deallocate(ptr, bytes);
}

inline PoolStats pool_stats() noexcept {
    return detail::global_pool().stats();
}

} // namespace geocoin::utils::locked_memory
