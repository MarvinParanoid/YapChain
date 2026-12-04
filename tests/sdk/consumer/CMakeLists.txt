# SPDX-License-Identifier: Apache-2.0
# An external project consuming the YapChain SDK through FetchContent (M2.11a), the way a wallet or service would.
# Real consumers pin a commit:
#   FetchContent_Declare(yapchain GIT_REPOSITORY https://github.com/<org>/YapChain.git GIT_TAG <full commit id>)
# The test points SOURCE_DIR at the tree under test instead.
cmake_minimum_required(VERSION 3.25)
project(yap_sdk_consumer LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(YAPCHAIN_SOURCE_DIR "" CACHE PATH "YapChain source tree under test")
option(CONSUMER_WITH_NETWORK "Also link yap::sdk_net (libcurl)" OFF)
include(FetchContent)
FetchContent_Declare(yapchain SOURCE_DIR "${YAPCHAIN_SOURCE_DIR}")
set(YAP_WITH_NETWORK ${CONSUMER_WITH_NETWORK})  # YapChain defaults to OFF as a subproject
FetchContent_MakeAvailable(yapchain)

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE yap::sdk)
if(CONSUMER_WITH_NETWORK)
  target_link_libraries(consumer PRIVATE yap::sdk_net)
  target_compile_definitions(consumer PRIVATE CONSUMER_WITH_NETWORK=1)
endif()
