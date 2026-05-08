/**
 * @file secure_memory.cpp
 * @brief Secure heap initialisation for OpenSSL secure allocator.
 *
 * Call SecureMemoryInit::init() once at process startup (before any
 * SecureBuffer allocations) to enable the OpenSSL secure heap.
 * The secure heap uses mlock() to prevent swapping of key material.
 */

#include "secure_memory.hpp"
#include <openssl/crypto.h>
#include <stdexcept>
#include <cstdio>

namespace clavemess {

/**
 * @brief Initialise the OpenSSL secure heap.
 *
 * @param heap_size  Total secure heap size in bytes (default: 128 KiB).
 *                   Must be a power of two.
 * @param min_unit   Minimum allocation unit (default: 16 bytes).
 */
void secure_memory_init(std::size_t heap_size, std::size_t min_unit) {
    /**
     * CRYPTO_secure_malloc_init sets up a locked memory region.
     * If it fails (e.g., insufficient mlock limit), fall back gracefully —
     * SecureAllocator will still zero memory on deallocation.
     */
    if (!CRYPTO_secure_malloc_initialized()) {
        int rc = CRYPTO_secure_malloc_init(heap_size, static_cast<int>(min_unit));
        if (rc == 0) {
            // Non-fatal: log warning but continue — zeroization still occurs
            fprintf(stderr,
                "[clavemess] WARNING: CRYPTO_secure_malloc_init failed "
                "(heap_size=%zu, min_unit=%zu). "
                "Key material will not be mlock()ed.\n",
                heap_size, min_unit);
        }
    }
}

/**
 * @brief Teardown the secure heap at process exit.
 *
 * Should be called after all SecureBuffer instances have been destroyed.
 */
void secure_memory_cleanup() {
    CRYPTO_secure_malloc_done();
}

} // namespace clavemess
