cmake_minimum_required(VERSION 3.20)
project(clavemess_crypto VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Security-hardened compile flags
add_compile_options(
    -Wall -Wextra -Wpedantic
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=2
    -fPIE
    -O2
)

# Position-independent code for shared library / pybind11
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Find dependencies
find_package(OpenSSL 3.0 REQUIRED)

# liboqs (0.15.0)
find_path(OQS_INCLUDE_DIR oqs/oqs.h
    PATHS /usr/local/include /usr/include
    REQUIRED
)
find_library(OQS_LIBRARY oqs
    PATHS /usr/local/lib /usr/lib
    REQUIRED
)

# pybind11
find_package(pybind11 REQUIRED)

# Python
find_package(Python3 REQUIRED COMPONENTS Interpreter Development)

# ──────────────────────────────────────────────────────────────
# Static crypto library (used by tests and pybind11 module)
# ──────────────────────────────────────────────────────────────
add_library(clavemess_crypto_core STATIC
    src/pqc_engine.cpp
    src/symmetric.cpp
    src/hybrid_kem.cpp
    src/zk_engine.cpp
    src/secure_memory.cpp
    src/anti_fraud.cpp
)

target_include_directories(clavemess_crypto_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${OQS_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(clavemess_crypto_core PUBLIC
    ${OQS_LIBRARY}
    OpenSSL::SSL
    OpenSSL::Crypto
)

# ──────────────────────────────────────────────────────────────
# pybind11 Python extension module
# ──────────────────────────────────────────────────────────────
pybind11_add_module(clavemess_crypto_py
    bindings/clavemess_crypto.cpp
)

target_link_libraries(clavemess_crypto_py PRIVATE
    clavemess_crypto_core
)

set_target_properties(clavemess_crypto_py PROPERTIES
    OUTPUT_NAME "clavemess_crypto"
)

# ──────────────────────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────────────────────
enable_testing()

add_executable(test_pqc tests/test_pqc.cpp)
target_link_libraries(test_pqc PRIVATE clavemess_crypto_core)
add_test(NAME test_pqc COMMAND test_pqc)

add_executable(test_anti_fraud tests/test_anti_fraud.cpp)
target_link_libraries(test_anti_fraud PRIVATE clavemess_crypto_core)
add_test(NAME test_anti_fraud COMMAND test_anti_fraud)

# ──────────────────────────────────────────────────────────────
# Install
# ──────────────────────────────────────────────────────────────
install(TARGETS clavemess_crypto_py
    LIBRARY DESTINATION ${CMAKE_INSTALL_PREFIX}
)
