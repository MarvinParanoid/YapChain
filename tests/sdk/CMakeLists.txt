# SPDX-License-Identifier: Apache-2.0
# SDK tests (M2.11a). Built in both the full and the SDK-only configuration.
include(Catch)
add_executable(yap_sdk_tests sdk_core_test.cpp sdk_observe_test.cpp sdk_journal_test.cpp)
target_link_libraries(yap_sdk_tests PRIVATE yap::sdk yap::sdk_fs nlohmann_json::nlohmann_json Catch2::Catch2WithMain)
target_compile_definitions(yap_sdk_tests PRIVATE YAP_TEST_VECTORS_DIR="${PROJECT_SOURCE_DIR}/test-vectors")
yap_target_warnings(yap_sdk_tests)
catch_discover_tests(yap_sdk_tests TEST_PREFIX "sdk:")
