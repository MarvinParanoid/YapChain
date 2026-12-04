# SPDX-License-Identifier: Apache-2.0
# Client SDK (M2.11a). yap::sdk is the portable core: no filesystem, network, LMDB, CometBFT or ABCI dependency;
# it delegates to the production crypto, codec, tx and keystore code (no second implementation).
add_library(yap_sdk STATIC core.cpp observe.cpp)
add_library(yap::sdk ALIAS yap_sdk)
target_include_directories(yap_sdk PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(yap_sdk PUBLIC yap::common yap::crypto yap::tx yap::wallet PRIVATE yap::codec nlohmann_json::nlohmann_json)
yap_target_warnings(yap_sdk)

# Native network access over the CometBFT RPC client (libcurl). Not part of the portable core.
if(YAP_WITH_NETWORK)
  add_library(yap_sdk_net STATIC node.cpp)
  add_library(yap::sdk_net ALIAS yap_sdk_net)
  target_link_libraries(yap_sdk_net PUBLIC yap::sdk yap::rpc PRIVATE yap::tx)
  yap_target_warnings(yap_sdk_net)
endif()

# Filesystem services (POSIX): the durable transaction journal. Not part of the portable core.
add_library(yap_sdk_fs STATIC journal.cpp)
add_library(yap::sdk_fs ALIAS yap_sdk_fs)
target_link_libraries(yap_sdk_fs PUBLIC yap::sdk PRIVATE nlohmann_json::nlohmann_json)
yap_target_warnings(yap_sdk_fs)

if(YAP_WITH_NETWORK AND YAP_BUILD_TESTS)
  # Live-network driver of tests/integration/test_live_sdk.py; also a usage example of the native SDK.
  add_executable(yap_sdk_live_check ${PROJECT_SOURCE_DIR}/examples/sdk/live_check.cpp)
  target_link_libraries(yap_sdk_live_check PRIVATE yap::sdk_net yap::sdk_fs nlohmann_json::nlohmann_json)
  yap_target_warnings(yap_sdk_live_check)
endif()
