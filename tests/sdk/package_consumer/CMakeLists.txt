# SPDX-License-Identifier: Apache-2.0
# An external project consuming an INSTALLED YapChain SDK through find_package (M2.11a, A6). It shares main.cpp with
# the FetchContent consumer and additionally links the journal and, when the package has it, the RPC client.
cmake_minimum_required(VERSION 3.25)
project(yap_sdk_package_consumer LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(YapChainSDK 0.1 REQUIRED)
add_executable(consumer ${CMAKE_CURRENT_SOURCE_DIR}/../consumer/main.cpp)
target_link_libraries(consumer PRIVATE YapChain::sdk YapChain::sdk_fs)
target_compile_definitions(consumer PRIVATE CONSUMER_WITH_JOURNAL=1)
if(YapChainSDK_WITH_NETWORK)
  target_link_libraries(consumer PRIVATE YapChain::sdk_net)
  target_compile_definitions(consumer PRIVATE CONSUMER_WITH_NETWORK=1)
endif()
