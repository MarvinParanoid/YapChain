# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.25)

project(YapChain
  VERSION 0.1.0
  DESCRIPTION "YapChain: the economy is real, the value is questionable"
  LANGUAGES C CXX)

# C++23 for all first-party code (ADR-0030). REQUIRED: a compiler without C++23 mode fails at
# configure time instead of silently falling back; tests/CMakeLists.txt also checks the effective
# -std of every first-party compile command (ci:cxx-standard).
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(PROJECT_IS_TOP_LEVEL AND NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

# As a subproject (FetchContent / add_subdirectory, M2.11a) YapChain defaults to the client SDK only: no tests, no
# -Werror, no network client (no libcurl needed). The consumer may still set any of these options explicitly; nothing
# is forced into its cache.
if(PROJECT_IS_TOP_LEVEL)
  set(_yap_top ON)
else()
  set(_yap_top OFF)
endif()
option(YAP_BUILD_TESTS "Build unit and vector tests" ${_yap_top})
option(YAP_WERROR "Treat warnings as errors" ${_yap_top})
option(YAP_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(YAP_FUZZ "Build libFuzzer targets (Clang only)" OFF)
option(YAP_WITH_ABCI "Build the ABCI++ adapter and yapd (needs the pinned protobuf build)" ON)
option(YAP_WITH_NETWORK "Build the CometBFT RPC client and the network commands of yap (needs libcurl >= 7.85)" ${_yap_top})
# SDK-only build: the wallet-side libraries and the SDK, without LMDB, CLI11, protobuf, the node or the CLI.
if(_yap_top)
  option(YAP_SDK_ONLY "Build only the client SDK (no node, CLI, storage, LMDB, ABCI)" OFF)
else()
  option(YAP_SDK_ONLY "Build only the client SDK (no node, CLI, storage, LMDB, ABCI)" ON)
endif()
if(YAP_SDK_ONLY)
  set(YAP_WITH_ABCI OFF)  # a normal variable: shadows the option for this project only
endif()
# Installable SDK package (find_package(YapChainSDK)): only from a top-level SDK-only build, so a node build never
# installs libraries and a FetchContent consumer never installs YapChain into its own prefix.
if(YAP_SDK_ONLY AND _yap_top AND NOT EMSCRIPTEN)
  set(YAP_SDK_INSTALL ON)
else()
  set(YAP_SDK_INSTALL OFF)
endif()
option(YAP_ALLOW_UNSUPPORTED_PLATFORM "Allow configuring on platforms other than Linux x86_64/aarch64" OFF)

# ADR-0012: supported platforms are Linux x86_64 and Linux aarch64.
# The portable SDK alone may also be built for WebAssembly (Emscripten, wasm32; M2.11a, docs/sdk-wasm.md).
if(EMSCRIPTEN AND NOT YAP_SDK_ONLY)
  message(FATAL_ERROR "Emscripten builds are supported for the client SDK only: configure with -DYAP_SDK_ONLY=ON")
endif()
if(EMSCRIPTEN)
  if(YAP_WITH_NETWORK OR YAP_BUILD_TESTS)
    message(FATAL_ERROR "Emscripten SDK builds need -DYAP_WITH_NETWORK=OFF -DYAP_BUILD_TESTS=OFF (no libcurl, no "
      "native test runner; the WASM module is tested by tools/wasm)")
  endif()
  # C++ exceptions carry the SDK's error codes; Emscripten disables them by default.
  add_compile_options(-fexceptions)
  add_link_options(-fexceptions)
elseif(NOT YAP_ALLOW_UNSUPPORTED_PLATFORM)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|aarch64|AMD64|arm64)$")
    message(FATAL_ERROR
      "Unsupported platform ${CMAKE_SYSTEM_NAME}/${CMAKE_SYSTEM_PROCESSOR}. "
      "Supported: Linux x86_64, Linux aarch64. Override with -DYAP_ALLOW_UNSUPPORTED_PLATFORM=ON.")
  endif()
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 13)
  message(FATAL_ERROR "GCC >= 13 required")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 18)
  # ADR-0030: Clang 17 cannot compile the C++23 std::tuple of libstdc++ 14 (make_tuple/forward_as_tuple,
  # used by Catch2 and Abseil), so C++23 requires Clang 18.
  message(FATAL_ERROR "Clang ${CMAKE_CXX_COMPILER_VERSION} is not supported: YapChain is C++23 and requires "
    "Clang >= 18 (or GCC >= 13). Clang 17 fails on the C++23 std::tuple of libstdc++ 14 (docs/adr/0030-cxx23.md).")
elseif(NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
  message(FATAL_ERROR "Supported compilers: GCC >= 13, Clang >= 18 (C++23, libstdc++)")
endif()

list(APPEND CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/cmake)
# Reproducible binaries (M2.8.5 B-2): no absolute source or build path (__FILE__, debug info) in any output, so
# two builders of one commit at different paths get identical binaries. The build-dir map comes last (more
# specific when the build tree lies inside the source tree).
set(YAP_PREFIX_MAP_FLAGS "-ffile-prefix-map=${PROJECT_SOURCE_DIR}=." "-ffile-prefix-map=${PROJECT_BINARY_DIR}=build")
add_compile_options(${YAP_PREFIX_MAP_FLAGS})
# Version discovery (M2.8.5): the source commit is embedded only when the builder states it (release artifacts:
# `yapnode.py build` passes it to the image build). It is never guessed at configure time, where it would go stale
# with later commits; a build without it reports "not recorded".
set(YAP_GIT_COMMIT "" CACHE STRING "Source commit embedded in yapd and yap (release artifacts); empty = not recorded")
if(YAP_GIT_COMMIT)
  # CMake regular expressions have no {n} repetition: check the length separately.
  string(REGEX REPLACE "-dirty$" "" _yap_commit_hex "${YAP_GIT_COMMIT}")
  string(LENGTH "${_yap_commit_hex}" _yap_commit_len)
  if(NOT _yap_commit_hex MATCHES "^[0-9a-f]+$" OR NOT _yap_commit_len EQUAL 40)
    message(FATAL_ERROR "YAP_GIT_COMMIT must be a full 40-hex commit id, optionally with -dirty")
  endif()
endif()
include(Warnings)
include(Sanitizers)
include(Dependencies)
if(YAP_WITH_ABCI)
  include(Protobuf)
endif()

add_subdirectory(src/common)
add_subdirectory(src/codec)
add_subdirectory(src/crypto)
add_subdirectory(src/tx)
add_subdirectory(src/wallet)
if(YAP_WITH_NETWORK)
  # System libcurl (TLS through the system's TLS library and CA store), see ADR-0029.
  find_package(CURL 7.85 REQUIRED)
  add_subdirectory(src/rpc)
endif()
add_subdirectory(src/sdk)
if(NOT YAP_SDK_ONLY)
  add_subdirectory(src/storage)
  add_subdirectory(src/merkle)
  add_subdirectory(src/state)
  add_subdirectory(src/chain)
  add_subdirectory(src/dev)
  add_subdirectory(src/cli)
  if(YAP_WITH_ABCI)
    add_subdirectory(src/abci)
    add_subdirectory(src/node)
  endif()
endif()

if(YAP_SDK_INSTALL)
  include(SdkInstall)
endif()

if(YAP_BUILD_TESTS OR YAP_FUZZ)
  enable_testing()
  if(YAP_SDK_ONLY)
    add_subdirectory(tests/sdk)
  else()
    add_subdirectory(tests)
  endif()
endif()
