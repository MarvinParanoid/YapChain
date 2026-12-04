# SPDX-License-Identifier: Apache-2.0
add_library(yap_test_support INTERFACE)
target_include_directories(yap_test_support INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/support)
target_link_libraries(yap_test_support INTERFACE yap::codec yap::crypto yap::tx yap::state yap::chain yap::storage yap::wallet yap::dev)

if(YAP_BUILD_TESTS)
  include(Catch)

  add_executable(yap_unit_tests
    unit/common_test.cpp
    unit/bytes_order_test.cpp
    unit/ycs_test.cpp
    unit/hash_test.cpp
    unit/ed25519_test.cpp
    unit/bech32m_test.cpp
    unit/address_test.cpp
    unit/tx_test.cpp
    unit/validation_test.cpp
    unit/ledger_test.cpp
    unit/economics_test.cpp
    unit/merkle_test.cpp
    unit/genesis_test.cpp
    unit/engine_test.cpp
    unit/storage_test.cpp
    unit/capacity_test.cpp
    unit/persistent_smt_test.cpp
    unit/recovery_test.cpp
    unit/history_test.cpp
    unit/wallet_test.cpp
    unit/dev_chain_test.cpp)
  target_link_libraries(yap_unit_tests PRIVATE yap_test_support nlohmann_json::nlohmann_json Catch2::Catch2WithMain)
  yap_target_warnings(yap_unit_tests)
  catch_discover_tests(yap_unit_tests TEST_PREFIX "unit:")

  add_executable(yap_vector_tests
    vectors/vectors_test.cpp
    vectors/tx_vectors_test.cpp
    vectors/validation_vectors_test.cpp
    vectors/economics_vectors_test.cpp
    vectors/merkle_vectors_test.cpp
    vectors/genesis_vectors_test.cpp
    vectors/blocks_vectors_test.cpp
    vectors/devblock_vectors_test.cpp)
  target_link_libraries(yap_vector_tests PRIVATE yap_test_support nlohmann_json::nlohmann_json Catch2::Catch2WithMain)
  target_compile_definitions(yap_vector_tests PRIVATE YAP_TEST_VECTORS_DIR="${PROJECT_SOURCE_DIR}/test-vectors")
  yap_target_warnings(yap_vector_tests)
  catch_discover_tests(yap_vector_tests TEST_PREFIX "vectors:")

  # Deterministic mutation smoke run of the fuzz targets; works with GCC (no libFuzzer needed).
  add_executable(yap_fuzz_smoke fuzz/fuzz_smoke_main.cpp fuzz/fuzz_ycs.cpp fuzz/fuzz_bech32m.cpp fuzz/fuzz_tx.cpp fuzz/fuzz_devblock.cpp)
  target_compile_definitions(yap_fuzz_smoke PRIVATE YAP_FUZZ_SMOKE=1)
  target_link_libraries(yap_fuzz_smoke PRIVATE yap_test_support)
  yap_target_warnings(yap_fuzz_smoke)
  # Scale of the long-running tests (crash:long run, the fuzz smoke runs): 100 % everywhere except where
  # a configuration is too slow to run them in full (docs/ci.md). The checks themselves never change.
  set(YAP_LONG_TEST_SCALE_PERCENT 100 CACHE STRING "Scale (1..100 %) of the long-running tests")
  if(NOT YAP_LONG_TEST_SCALE_PERCENT MATCHES "^[0-9]+$" OR YAP_LONG_TEST_SCALE_PERCENT LESS 1 OR
     YAP_LONG_TEST_SCALE_PERCENT GREATER 100)
    message(FATAL_ERROR "YAP_LONG_TEST_SCALE_PERCENT must be 1..100")
  endif()
  if(NOT YAP_LONG_TEST_SCALE_PERCENT EQUAL 100)
    message(STATUS "long-running tests scaled to ${YAP_LONG_TEST_SCALE_PERCENT} %")
  endif()
  math(EXPR _yap_fuzz_iter "200000 * ${YAP_LONG_TEST_SCALE_PERCENT} / 100")
  math(EXPR _yap_fuzz_iter_abci "100000 * ${YAP_LONG_TEST_SCALE_PERCENT} / 100")
  add_test(NAME fuzz_smoke COMMAND yap_fuzz_smoke ${_yap_fuzz_iter})

  # CLI tests drive the real `yap` binary as a subprocess.
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME cli:keys COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_keys_cli.py $<TARGET_FILE:yap>)
  add_executable(yap_test_corrupt tools/corrupt_store.cpp)
  target_link_libraries(yap_test_corrupt PRIVATE yap_test_support)
  yap_target_warnings(yap_test_corrupt)
  add_test(NAME cli:dev COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_dev_cli.py $<TARGET_FILE:yap> $<TARGET_FILE:yap_test_corrupt>)
  add_test(NAME cli:storage COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_storage_cli.py $<TARGET_FILE:yap>)
  # GitHub workflow syntax, pinning, permissions, timeouts and the build matrix (tools/ci).
  add_test(NAME ci:workflows COMMAND Python3::Interpreter -I ${PROJECT_SOURCE_DIR}/tools/ci/check_workflows.py ${PROJECT_SOURCE_DIR})
  set_tests_properties(ci:workflows PROPERTIES SKIP_RETURN_CODE 77)
  # The checker itself reports every weakening of the mandatory CI (negative cases).
  add_test(NAME ci:workflows-checker COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ci/test_check_workflows.py ${PROJECT_SOURCE_DIR})
  set_tests_properties(ci:workflows-checker PROPERTIES SKIP_RETURN_CODE 77)
  # Every first-party translation unit of this build is compiled as C++23 (ADR-0030), checked from the
  # actual compile commands, so each CI job proves it for its own compiler and architecture.
  add_test(NAME ci:cxx-standard COMMAND Python3::Interpreter -I ${PROJECT_SOURCE_DIR}/tools/ci/check_cxx_standard.py
    ${CMAKE_BINARY_DIR} ${PROJECT_SOURCE_DIR})
  set_tests_properties(ci:cxx-standard PROPERTIES SKIP_RETURN_CODE 77)
  add_test(NAME ci:cxx-standard-checker COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ci/test_check_cxx_standard.py)
  # Hardened acquisition of the pinned archives (M2.7): retries, timeouts, 403, truncation, hash mismatch,
  # atomic publication and agreement of the manifest with the cmake/localnet pins; loopback only.
  add_test(NAME ci:sbom-gate COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ci/test_sbom_gate.py)
  add_test(NAME ci:fetch-deps COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ci/test_fetch_deps.py)
  # Stale ABCI socket oracle of the container suite (M2.7.1): judged by connect/Echo behaviour, never by
  # inode or timestamps; real Unix sockets in a temporary directory, no Docker or privileges.
  add_test(NAME docker:socket-oracle COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/docker/test_socket_oracle.py)
  # Final state verification of the container suite (M2.7.2): quiescence over a whole window, coverage
  # through the quiescent height, reference root per durable height; simulated clock, no Docker.
  add_test(NAME docker:final-state COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/docker/test_final_state.py)
  # The live tests' independent model (audit M2.8.1 M2, L4): nonce order, expiry, TTL, signatures, registered
  # contents and reference roots on a fake chain built from tools/refgen; mutations must fail.
  add_test(NAME model:live-oracle COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_model.py)
  # Durable-history oracle of the exactly-once checks (audit M2.8.1 L3, L5): synthetic yapd logs, including the
  # durable write without its Commit line, re-application, gaps and rollbacks.
  add_test(NAME model:durable-log COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_durable_log.py)
  # Backup archive validation and restore extraction (audit M2.8.1 M1): malicious archives in a temporary
  # directory, Docker calls stubbed, no privileges.
  add_test(NAME ops:backup-archive COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_backup_archive.py)
  # Fail-closed guards of validator recovery (audit M2.8.1 M9): floor above the backup's heights, no local twin.
  add_test(NAME ops:restore-validator COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_restore_validator.py)
  add_test(NAME ops:storage COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_storage_ops.py)
  add_test(NAME ops:profile COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_profile_ops.py)
  add_test(NAME ops:recovery COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_recovery_ops.py)
  add_test(NAME ops:entrypoint COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_entrypoint.py)
  add_test(NAME ops:faucet_logic COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_faucet_logic.py)
  add_test(NAME ops:gateway COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_gateway.py $<TARGET_FILE:yap>)
  add_test(NAME ops:gateway_keepalive COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_gateway_keepalive.py)
  # The public RPC gateway for browser clients (M2.11d): route allowlist, CORS, limits, timeouts, TLS; hermetic.
  add_test(NAME ops:public_gateway COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_public_gateway.py $<TARGET_FILE:yap>)
  add_test(NAME ops:public_gateway_faults COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_public_gateway_faults.py)
  add_test(NAME ops:public_gateway_packaging COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_public_gateway_packaging.py)
  add_test(NAME ops:public_gateway_ipv6 COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_public_gateway_ipv6.py)
  set_tests_properties(ops:public_gateway_ipv6 PROPERTIES SKIP_RETURN_CODE 77)  # visible SKIP when the host has no IPv6
  # One TLS-terminating reverse proxy in front (needs Docker and an nginx image; exit 77 = visible skip).
  add_test(NAME ops:public_gateway_proxy COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_public_gateway_proxy.py)
  set_tests_properties(ops:public_gateway_proxy PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE LABELS "live;docker" SKIP_RETURN_CODE 77)
  # Adversarial load inside the real Compose service limits (needs Docker and a python3 image; exit 77 = skipped).
  add_test(NAME ops:public_gateway_compose COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/ops/test_public_gateway_compose.py)
  set_tests_properties(ops:public_gateway_compose PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE LABELS "live;docker" SKIP_RETURN_CODE 77)
  add_test(NAME e2e:workflow COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/e2e/test_e2e_workflow.py $<TARGET_FILE:yap>)
  add_test(NAME cli:tx COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_tx_cli.py $<TARGET_FILE:yap>)

  if(YAP_WITH_ABCI)
    add_executable(yap_abci_tests abci/transport_test.cpp abci/application_test.cpp)
    target_include_directories(yap_abci_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/abci)
    target_link_libraries(yap_abci_tests PRIVATE yap_test_support yap::abci yap::abci_app nlohmann_json::nlohmann_json
      Catch2::Catch2WithMain)
    target_compile_definitions(yap_abci_tests PRIVATE YAP_PROTO_DIR="${PROJECT_SOURCE_DIR}/third_party/cometbft-proto")
    yap_target_warnings(yap_abci_tests)
    catch_discover_tests(yap_abci_tests TEST_PREFIX "abci:")
    add_executable(yap_abci_fuzz_smoke fuzz/fuzz_abci_smoke_main.cpp fuzz/fuzz_abci.cpp)
    target_compile_definitions(yap_abci_fuzz_smoke PRIVATE YAP_FUZZ_SMOKE=1)
    target_link_libraries(yap_abci_fuzz_smoke PRIVATE yap::abci)
    yap_target_warnings(yap_abci_fuzz_smoke)
    add_test(NAME fuzz_smoke_abci COMMAND yap_abci_fuzz_smoke ${_yap_fuzz_iter_abci})
    # Container health/readiness probe against the real yapd and against impostor servers (M2.7).
    add_test(NAME node:abci_probe
      COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/node/test_abci_probe.py
              $<TARGET_FILE:yap_abci_probe> $<TARGET_FILE:yapd>)
    # Storage capacity configuration of the real yapd (ADR-0032).
    add_test(NAME node:yapd_storage
      COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/node/test_yapd_storage.py $<TARGET_FILE:yapd>)
    # The production yapd has no crash hooks; only yapd-test-hooks does (M2.4f).
    add_test(NAME node:no_test_hooks_in_yapd
      COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/node/test_yapd_hooks.py
              $<TARGET_FILE:yapd> $<TARGET_FILE:yapd_test_hooks>)

    # Live test with a real CometBFT v0.40.0 (built from the verified source archive by
    # scripts/localnet/localnet.py build-cometbft). Registered only when the binary is given.
    set(YAP_COMETBFT_BIN "" CACHE FILEPATH "CometBFT v0.40.0 binary for the live integration test")
    if(YAP_COMETBFT_BIN)
      add_test(NAME integration:live_cometbft
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_cometbft.py
                $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN} $<TARGET_FILE:yapd_test_hooks>)
      set_tests_properties(integration:live_cometbft PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE)
      # Four independent validators (M2.4): consensus, distributed transactions, rewards, blocksync.
      add_test(NAME integration:live_multival
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_multival.py
                $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
      set_tests_properties(integration:live_multival PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE)
      if(YAP_WITH_NETWORK)
        # Network CLI on a live four-validator + full-node network (M2.6).
        add_test(NAME integration:live_netcli
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_netcli.py
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:live_netcli PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE LABELS "live")
        # Public RPC gateway in front of a live full node (M2.11d): the browser flow, blocked admin routes.
        add_test(NAME integration:live_public_gateway
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_public_gateway.py
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:live_public_gateway PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE LABELS "live")
        # Downstream conformance of integration contract v1 (M2.8.5): only the documented CLI/query surface,
        # expected values from the independent Python reference.
        add_test(NAME integration:live_contract
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_contract.py
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:live_contract PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE LABELS "live")
        # The native client SDK (M2.11a) on a live network: identity, executed, resend, superseded, §6.3 non-execution.
        add_test(NAME integration:live_sdk
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_sdk.py
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN} $<TARGET_FILE:yap_sdk_live_check>)
        set_tests_properties(integration:live_sdk PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE LABELS "live")
        # Event vocabulary of the integration contract (section 8.1, events_api 1), live (M2.11b).
        add_test(NAME integration:live_events
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_events.py
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:live_events PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE LABELS "live")
        # Faucet acceptance F-1…F-18 (M2.9b) on four real validators: quotas, idempotency, crashes, quorum loss,
        # the §6.3 proof and same-nonce replacement, foreign nonce use, stale journal. Not in the mandatory CI set.
        add_test(NAME integration:live_faucet
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_faucet.py
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:live_faucet PROPERTIES TIMEOUT 2400 RUN_SERIAL TRUE LABELS "live;faucet")
      endif()
      # Fault tolerance of the four-validator network through the netfault P2P proxy (M2.5).
      set(YAP_FAULT_SCENARIOS infra quorum partition latency crash fullnode)
      foreach(scenario IN LISTS YAP_FAULT_SCENARIOS)
        add_test(NAME integration:fault_${scenario}
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_faults.py ${scenario}
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN} $<TARGET_FILE:yapd_test_hooks>)
        set_tests_properties(integration:fault_${scenario} PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE LABELS "live;fault")
      endforeach()
      # The crash scenario again on a real filesystem with fsync (/tmp is tmpfs here).
      set(YAP_LIVE_DISK_DIR "/var/tmp" CACHE PATH "Directory on a real (non-tmpfs) filesystem for the disk crash test")
      add_test(NAME integration:fault_crash_disk
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_faults.py crash
                $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN} $<TARGET_FILE:yapd_test_hooks>)
      set_tests_properties(integration:fault_crash_disk PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE LABELS "live;fault"
        ENVIRONMENT "YAP_LIVE_PARENT=${YAP_LIVE_DISK_DIR}")
      # Storage exhaustion and recovery on four live validators (M2.8.3, ADR-0032): MAP_FULL of every node and
      # a disk-full (file size limit) of one node, both recovered and checked by the independent model.
      foreach(scenario IN ITEMS mapfull diskfull)
        add_test(NAME integration:storage_${scenario}
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_storage.py ${scenario}
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:storage_${scenario} PROPERTIES TIMEOUT 2400 RUN_SERIAL TRUE LABELS "live;fault")
      endforeach()
      # Hybrid block production on four live validators (M2.8.4c, ADR-0033, ADR-0035): idle at the heartbeat,
      # proof blocks, settlements by consensus time, H-LOOP eviction, quorum loss with stale timestamps, rule C1,
      # restart after inactivity. Long-running: with the fault scenarios (extended workflow).
      add_test(NAME integration:hybrid_production
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_hybrid.py
                $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
      set_tests_properties(integration:hybrid_production PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE LABELS "live;fault")
      # Validator recovery (M2.8.4d, ADR-0037): storage loss and resync, signing-state refusals, floor restore with
      # peer checks, quorum loss (H3) and handover, the single-validator profile. Long-running: extended workflow.
      foreach(scenario IN ITEMS storage signing restore single)
        add_test(NAME integration:recovery_${scenario}
          COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_recovery.py ${scenario}
                  $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
        set_tests_properties(integration:recovery_${scenario} PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE LABELS "live;recovery")
      endforeach()
      # Distributed soak (M2.5g): >= 1000 blocks, >= 10 000 executed transactions, random faults, fixed
      # seed. Too long for the regular suite: runs only with `ctest -C soak -R integration:soak`.
      add_test(NAME integration:soak CONFIGURATIONS soak
        COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_live_soak.py
                $<TARGET_FILE:yap> $<TARGET_FILE:yapd> ${YAP_COMETBFT_BIN})
      set_tests_properties(integration:soak PROPERTIES TIMEOUT 18000 RUN_SERIAL TRUE LABELS "live;soak")
    endif()
  endif()

  if(YAP_WITH_NETWORK)
    # CometBFT RPC client against a local mock HTTP server (M2.6).
    add_executable(yap_rpc_tests rpc/rpc_client_test.cpp)
    target_link_libraries(yap_rpc_tests PRIVATE yap::rpc Catch2::Catch2WithMain)
    yap_target_warnings(yap_rpc_tests)
    catch_discover_tests(yap_rpc_tests TEST_PREFIX "rpc:")
    add_executable(yap_rpc_fuzz_smoke fuzz/fuzz_rpc_smoke_main.cpp fuzz/fuzz_rpc.cpp)
    target_compile_definitions(yap_rpc_fuzz_smoke PRIVATE YAP_FUZZ_SMOKE=1)
    target_link_libraries(yap_rpc_fuzz_smoke PRIVATE yap::rpc)
    yap_target_warnings(yap_rpc_fuzz_smoke)
    add_test(NAME fuzz_smoke_rpc COMMAND yap_rpc_fuzz_smoke ${_yap_fuzz_iter})
    add_test(NAME cli:net_config COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_net_config.py $<TARGET_FILE:yap>)
    add_test(NAME cli:net_queries COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_net_queries.py $<TARGET_FILE:yap>)
    add_test(NAME cli:net_send COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_net_send.py $<TARGET_FILE:yap>)
    add_test(NAME cli:net_wait COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_net_wait.py $<TARGET_FILE:yap>)
    # Outcomes after a broadcast and the local fee limit (audit M2.8.1 M7, M8).
    add_test(NAME cli:net_safety COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_net_safety.py $<TARGET_FILE:yap>)
    # Consumer procedures of integration contract v1, revision 1 (M2.8.5a): deposit scanning by inclusion against
    # repeated inclusions of the reference model, the safe non-execution observation, exit 0/6 scope, identity pin.
    # Bearer token for the authenticating gateway (M2.9a).
    add_test(NAME cli:net_token COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_net_token.py $<TARGET_FILE:yap>)
    add_test(NAME cli:contract_consumer COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_contract_consumer.py $<TARGET_FILE:yap>)
    # Differential test against an accepted baseline `yap` binary (M2.11e): identical exit codes, stdout, stderr and
    # RPC request sequences over a scenario matrix. Registered only when a baseline is configured.
    set(YAP_CLI_BASELINE "" CACHE FILEPATH "Accepted baseline yap binary for cli:differential (empty = test not registered)")
    if(YAP_CLI_BASELINE)
      add_test(NAME cli:differential COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/cli/test_cli_differential.py $<TARGET_FILE:yap> ${YAP_CLI_BASELINE}
        "ERR_NONCE executed=otherupper,ERR_NONCE executed=otherupper (human),ERR_NONCE executed=noheight,ERR_NONCE executed=noheight (human),ERR_NONCE executed=wrongsender,ERR_NONCE executed=wrongsender (human),ERR_NONCE executed=nonce_wrong,ERR_NONCE executed=nonce_wrong (human),send broadcast=unconfirmed,send broadcast=unconfirmed (human),send broadcast=invalid,send broadcast=invalid (human),transfer unconfirmed")
    endif()
  endif()

  # Crash-recovery tests fork child processes that are killed with SIGKILL.
  add_executable(yap_crash_tests crash/crash_recovery_test.cpp)
  target_link_libraries(yap_crash_tests PRIVATE yap_test_support Catch2::Catch2WithMain)
  yap_target_warnings(yap_crash_tests)
  catch_discover_tests(yap_crash_tests TEST_PREFIX "crash:" PROPERTIES TIMEOUT 1800
    ENVIRONMENT "YAP_LONG_TEST_SCALE_PERCENT=${YAP_LONG_TEST_SCALE_PERCENT}")

  # Benchmark (not a test): full SMT recomputation vs incremental persistent updates.
  add_executable(yap_smt_bench bench/smt_bench.cpp)
  target_link_libraries(yap_smt_bench PRIVATE yap_test_support)
  yap_target_warnings(yap_smt_bench)
  # End-to-end block cost on LMDB (M2.8.1a: cost of the integrity checks of audit M5, M6, L1).
  add_executable(yap_engine_bench bench/engine_bench.cpp)
  target_link_libraries(yap_engine_bench PRIVATE yap_test_support yap::storage)
  yap_target_warnings(yap_engine_bench)
endif()

if(YAP_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "YAP_FUZZ requires Clang (libFuzzer)")
  endif()
  set(_yap_fuzz_targets ycs bech32m tx devblock)
  if(YAP_WITH_ABCI)
    list(APPEND _yap_fuzz_targets abci)
  endif()
  if(YAP_WITH_NETWORK)
    list(APPEND _yap_fuzz_targets rpc)
  endif()
  foreach(target IN LISTS _yap_fuzz_targets)
    add_executable(fuzz_${target} fuzz/fuzz_${target}.cpp)
    target_link_libraries(fuzz_${target} PRIVATE yap_test_support)
    if(target STREQUAL "abci")
      target_link_libraries(fuzz_${target} PRIVATE yap::abci)
    endif()
    if(target STREQUAL "rpc")
      target_link_libraries(fuzz_${target} PRIVATE yap::rpc)
    endif()
    target_compile_options(fuzz_${target} PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer,address,undefined)
    yap_target_warnings(fuzz_${target})
  endforeach()
endif()

if(YAP_BUILD_TESTS)
  add_subdirectory(sdk)
endif()
