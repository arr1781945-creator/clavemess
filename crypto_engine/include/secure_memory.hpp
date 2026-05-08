#pragma once
/**
 * @file secure_memory.hpp
 * @brief Secure memory allocation, zeroization, and constant-time operations.
 *
 * All cryptographic buffers MUST use SecureBuffer to ensure automatic
 * zeroization on destruction. Use constant_time_compare() instead of
 * memcmp() for any security-sensitive comparison.
 */

#include <cstddef>
#include <cstdint>
#include <vector>
#include <string>
#include <memory>
#include <openssl/crypto.h>

namespace clavemess {

/**
 * @brief Securely zero a memory region.
 *
 * Uses OPENSSL_cleanse which is guaranteed not to be optimised away by
 * compilers. Must be called before freeing any buffer holding key material.
 *
 * @param ptr   Pointer to the memory region.
 * @param size  Number of bytes to zero.
 */
inline void secure_zero(void* ptr, std::size_t size) noexcept {
    OPENSSL_cleanse(ptr, size);
}

/**
 * @brief Constant-time memory comparison.
 *
 * Equivalent to CRYPTO_memcmp. Returns 0 when equal, non-zero otherwise.
 * Timing does NOT depend on content — safe for MAC / signature comparison.
 *
 * @param a     First buffer.
 * @param b     Second buffer.
 * @param size  Number of bytes to compare.
 * @return      0 if equal, non-zero if different.
 */
inline int constant_time_compare(const void* a, const void* b,
                                  std::size_t size) noexcept {
    return CRYPTO_memcmp(a, b, size);
}

/**
 * @brief STL-compatible allocator that zeroes memory on deallocation.
 *
 * Wraps OPENSSL_secure_malloc / OPENSSL_secure_free when the secure heap
 * is available; falls back to ::operator new with explicit zeroization.
 */
template <typename T>
struct SecureAllocator {
    using value_type = T;

    SecureAllocator() noexcept = default;

    template <typename U>
    SecureAllocator(const SecureAllocator<U>&) noexcept {}

    /**
     * @brief Allocate n objects of type T.
     */
    T* allocate(std::size_t n) {
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            throw std::bad_alloc{};
        }
        void* p = OPENSSL_secure_malloc(n * sizeof(T));
        if (!p) throw std::bad_alloc{};
        return static_cast<T*>(p);
    }

    /**
     * @brief Zero and free n objects of type T.
     */
    void deallocate(T* p, std::size_t n) noexcept {
        OPENSSL_cleanse(p, n * sizeof(T));
        OPENSSL_secure_free(p);
    }

    template <typename U>
    bool operator==(const SecureAllocator<U>&) const noexcept { return true; }
    template <typename U>
    bool operator!=(const SecureAllocator<U>&) const noexcept { return false; }
};

/**
 * @brief Secure byte vector — contents zeroed on destruction.
 *
 * Use this type for all intermediate key material, plaintexts, and
 * cryptographic secrets. Never copy to a plain std::vector.
 */
using SecureBuffer = std::vector<uint8_t, SecureAllocator<uint8_t>>;

/**
 * @brief Secure string — contents zeroed on destruction.
 */
using SecureString = std::basic_string<char, std::char_traits<char>,
                                        SecureAllocator<char>>;

/**
 * @brief RAII wrapper that zeros an arbitrary POD on destruction.
 *
 * @tparam T  Must be trivially destructible (key struct, fixed array, etc.).
 */
template <typename T>
class SecureObject {
public:
    SecureObject() { secure_zero(&obj_, sizeof(T)); }
    ~SecureObject() { secure_zero(&obj_, sizeof(T)); }

    SecureObject(const SecureObject&) = delete;
    SecureObject& operator=(const SecureObject&) = delete;

    T& get() noexcept { return obj_; }
    const T& get() const noexcept { return obj_; }

private:
    T obj_;
};

} // namespace clavemess
