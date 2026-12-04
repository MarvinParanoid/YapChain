# SPDX-License-Identifier: Apache-2.0
#
# Install and export of the client SDK (M2.11a): `cmake --install` of a top-level -DYAP_SDK_ONLY=ON build gives a
# relocatable prefix with
#   include/yap/...                       headers of common, codec, crypto, tx, wallet, sdk (and rpc with network)
#   lib/libyap_*.a                        static libraries
#   lib/yapchain-sdk/libsodium.a          the pinned libsodium the libraries were built against (ADR-0018)
#   lib/cmake/YapChainSDK/                package config: find_package(YapChainSDK 0.1 REQUIRED)
#   share/doc/yapchain-sdk/               licences
# Targets: YapChain::sdk (portable core), YapChain::sdk_fs (POSIX journal), YapChain::sdk_net (CometBFT RPC, only
# when built with YAP_WITH_NETWORK). Static libraries only; no ABI stability is promised (source compatibility within
# one minor version, see docs/sdk.md).
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(_yap_sdk_targets yap_common yap_codec yap_crypto yap_tx yap_wallet yap_sdk yap_sdk_fs)
set(_yap_sdk_header_dirs common codec crypto tx wallet sdk)
if(YAP_WITH_NETWORK)
  list(APPEND _yap_sdk_targets yap_rpc yap_sdk_net)
  list(APPEND _yap_sdk_header_dirs rpc)
endif()
foreach(_t IN LISTS _yap_sdk_targets)
  string(REGEX REPLACE "^yap_" "" _name "${_t}")
  set_target_properties(${_t} PROPERTIES EXPORT_NAME ${_name})
endforeach()
install(TARGETS ${_yap_sdk_targets} EXPORT YapChainSDKTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
foreach(_d IN LISTS _yap_sdk_header_dirs)
  install(DIRECTORY ${PROJECT_SOURCE_DIR}/src/${_d}/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endforeach()

# libsodium: a link-only dependency (no public header includes sodium.h). The package config recreates the imported
# target YapChain::sodium the exported link interfaces name.
install(FILES "${_yap_sodium_prefix}/lib/libsodium.a" DESTINATION ${CMAKE_INSTALL_LIBDIR}/yapchain-sdk)
install(FILES "${CMAKE_BINARY_DIR}/_deps/libsodium/src/yap_libsodium_build/LICENSE"
  DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/yapchain-sdk RENAME LICENSE.libsodium)
install(FILES "${PROJECT_SOURCE_DIR}/LICENSE" DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/yapchain-sdk OPTIONAL)

set(_yap_sdk_cmake_dir ${CMAKE_INSTALL_LIBDIR}/cmake/YapChainSDK)
install(EXPORT YapChainSDKTargets NAMESPACE YapChain:: DESTINATION ${_yap_sdk_cmake_dir})
set(YAP_SDK_WITH_NETWORK ${YAP_WITH_NETWORK})
configure_package_config_file(${PROJECT_SOURCE_DIR}/cmake/YapChainSDKConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/YapChainSDKConfig.cmake
  INSTALL_DESTINATION ${_yap_sdk_cmake_dir})
# 0.x: only the same minor version is compatible (no ABI or API stability promise yet).
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/YapChainSDKConfigVersion.cmake
  VERSION ${PROJECT_VERSION} COMPATIBILITY SameMinorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/YapChainSDKConfig.cmake ${CMAKE_CURRENT_BINARY_DIR}/YapChainSDKConfigVersion.cmake
  DESTINATION ${_yap_sdk_cmake_dir})
