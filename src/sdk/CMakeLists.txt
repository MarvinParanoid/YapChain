# SPDX-License-Identifier: Apache-2.0
# Client SDK (M2.11a). yap::sdk is the portable core: no filesystem, network, LMDB, CometBFT or ABCI dependency;
# it delegates to the production crypto, codec, tx and keystore code (no second implementation).
add_library(yap_sdk STATIC core.cpp observe.cpp)
add_library(yap::sdk ALIAS yap_sdk)
target_include_directories(yap_sdk PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(yap_sdk PUBLIC yap::common yap::crypto yap::tx yap::wallet PRIVATE yap::codec nlohmann_json::nlohmann_json)
yap_target_warnings(yap_sdk)

# Native network access over the CometBFT RPC client (libcurl). Not part of the portable core.
if(YAP_WITH_NETWORK)
  add_library(yap_sdk_net STATIC node.cpp)
  add_library(yap::sdk_net ALIAS yap_sdk_net)
  target_link_libraries(yap_sdk_net PUBLIC yap::sdk yap::rpc PRIVATE yap::tx)
  yap_target_warnings(yap_sdk_net)
endif()

# Filesystem services (POSIX): the durable transaction journal. Not part of the portable core (not built for WASM:
# a browser keeps its journal in IndexedDB).
if(NOT EMSCRIPTEN)
  add_library(yap_sdk_fs STATIC journal.cpp)
  add_library(yap::sdk_fs ALIAS yap_sdk_fs)
  target_link_libraries(yap_sdk_fs PUBLIC yap::sdk PRIVATE nlohmann_json::nlohmann_json)
  yap_target_warnings(yap_sdk_fs)
endif()

if(YAP_WITH_NETWORK AND YAP_BUILD_TESTS)
  # Live-network driver of tests/integration/test_live_sdk.py; also a usage example of the native SDK.
  add_executable(yap_sdk_live_check ${PROJECT_SOURCE_DIR}/examples/sdk/live_check.cpp)
  target_link_libraries(yap_sdk_live_check PRIVATE yap::sdk_net yap::sdk_fs nlohmann_json::nlohmann_json)
  yap_target_warnings(yap_sdk_live_check)
endif()

if(EMSCRIPTEN)
  # The WebAssembly module of the portable SDK (docs/sdk-wasm.md): an ES module factory `createYapSdk` exposing
  # `call(method, argsJson)`. Single-threaded (no SharedArrayBuffer/COOP/COEP); no eval (strict CSP with only
  # 'wasm-unsafe-eval'); memory grows to 4 GiB for Argon2id (MODERATE needs 256 MiB, SENSITIVE 1 GiB).
  # yap_sdk_wasm is the release module; yap_sdk_wasm_test adds the test-only API (YAP_WASM_TEST_API) and is never
  # shipped.
  foreach(_t yap_sdk_wasm yap_sdk_wasm_test)
    add_executable(${_t} wasm/yap_sdk_wasm.cpp)
    target_link_libraries(${_t} PRIVATE yap::sdk yap::wallet yap::tx yap::sodium nlohmann_json::nlohmann_json embind)
    target_link_options(${_t} PRIVATE
      -sMODULARIZE=1 -sEXPORT_NAME=createYapSdk -sEXPORT_ES6=1 -sENVIRONMENT=web,worker,node
      -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=33554432 -sMAXIMUM_MEMORY=4294967296 -sSTACK_SIZE=1048576
      -sFILESYSTEM=0 -sASSERTIONS=0 -sDYNAMIC_EXECUTION=0)
    yap_target_warnings(${_t})
  endforeach()
  target_compile_definitions(yap_sdk_wasm_test PRIVATE YAP_WASM_TEST_API=1)
endif()
