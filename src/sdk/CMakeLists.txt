# SPDX-License-Identifier: Apache-2.0
# Client SDK (M2.11a). yap::sdk is the portable core: no filesystem, network, LMDB, CometBFT or ABCI dependency;
# it delegates to the production crypto, codec, tx and keystore code (no second implementation).
add_library(yap_sdk STATIC core.cpp)
add_library(yap::sdk ALIAS yap_sdk)
target_include_directories(yap_sdk PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(yap_sdk PUBLIC yap::common yap::crypto yap::tx yap::wallet PRIVATE yap::codec)
yap_target_warnings(yap_sdk)
