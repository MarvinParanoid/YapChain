# SPDX-License-Identifier: Apache-2.0
# SDK tests (M2.11a). Built in both the full and the SDK-only configuration.
include(Catch)
add_executable(yap_sdk_tests sdk_core_test.cpp sdk_observe_test.cpp sdk_journal_test.cpp)
target_link_libraries(yap_sdk_tests PRIVATE yap::sdk yap::sdk_fs nlohmann_json::nlohmann_json Catch2::Catch2WithMain)
target_compile_definitions(yap_sdk_tests PRIVATE YAP_TEST_VECTORS_DIR="${PROJECT_SOURCE_DIR}/test-vectors")
yap_target_warnings(yap_sdk_tests)
catch_discover_tests(yap_sdk_tests TEST_PREFIX "sdk:")

# An external project consuming the SDK through FetchContent, built with each available supported compiler (A4).
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(_yap_consumer_compilers "")
foreach(_pair IN ITEMS "gcc:g++" "clang:clang++")
  string(REPLACE ":" ";" _cc_cxx "${_pair}")
  list(GET _cc_cxx 1 _cxx)
  find_program(_yap_have_${_cxx} NAMES ${_cxx})
  if(_yap_have_${_cxx})
    list(APPEND _yap_consumer_compilers "${_pair}")
  endif()
endforeach()
add_test(NAME sdk:consumer
  COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/test_consumer.py ${PROJECT_SOURCE_DIR}
          ${CMAKE_CURRENT_BINARY_DIR}/consumer "${YAP_DEPS_DIR}" ${_yap_consumer_compilers})
set_tests_properties(sdk:consumer PROPERTIES TIMEOUT 1800 LABELS "consumer")

if(YAP_WITH_NETWORK)
  target_sources(yap_sdk_tests PRIVATE sdk_node_test.cpp)
  target_link_libraries(yap_sdk_tests PRIVATE yap::sdk_net)
endif()

# The WebAssembly module, built in the pinned Emscripten image and tested under Node (docs/sdk-wasm.md). Needs Docker
# and the image; opt-in so that native CI jobs are unaffected.
option(YAP_TEST_WASM "Register sdk:wasm (needs Docker; builds the SDK WebAssembly module)" OFF)
if(YAP_TEST_WASM)
  add_test(NAME sdk:wasm COMMAND ${PROJECT_SOURCE_DIR}/tools/wasm/build.sh ${CMAKE_CURRENT_BINARY_DIR}/wasm "${YAP_DEPS_DIR}")
  set_tests_properties(sdk:wasm PROPERTIES TIMEOUT 3600 LABELS "wasm")
endif()
