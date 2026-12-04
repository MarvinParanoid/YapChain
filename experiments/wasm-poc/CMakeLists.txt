# SPDX-License-Identifier: Apache-2.0
# EXPERIMENT ONLY (M2.11c wasm PoC). Standalone top-level project that pulls the production wallet-side libraries
# (common, codec, crypto, tx, wallet, sdk) in with add_subdirectory, so the top-level CMakeLists.txt is untouched.
# It replaces cmake/Dependencies.cmake (whose libsodium ExternalProject runs the host ./configure) by an IMPORTED
# libsodium built for wasm32 (see scripts/build.sh) and nlohmann_json from the pinned archive.
cmake_minimum_required(VERSION 3.25)
project(yap_wasm_poc LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT EMSCRIPTEN)
  message(FATAL_ERROR "build with emcmake")
endif()
get_filename_component(YAP_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(YAP_WERROR OFF)
set(YAP_SANITIZE OFF)
list(APPEND CMAKE_MODULE_PATH ${YAP_ROOT}/cmake)
include(Warnings)

set(YAP_SODIUM_PREFIX "" CACHE PATH "wasm32 libsodium install prefix")
set(YAP_JSON_ARCHIVE "" CACHE FILEPATH "json-3.12.0.tar.xz")
add_library(yap_sodium STATIC IMPORTED GLOBAL)
set_target_properties(yap_sodium PROPERTIES IMPORTED_LOCATION "${YAP_SODIUM_PREFIX}/lib/libsodium.a"
  INTERFACE_INCLUDE_DIRECTORIES "${YAP_SODIUM_PREFIX}/include")
add_library(yap::sodium ALIAS yap_sodium)

include(FetchContent)
FetchContent_Declare(nlohmann_json URL "file://${YAP_JSON_ARCHIVE}"
  URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa DOWNLOAD_EXTRACT_TIMESTAMP TRUE SYSTEM)
set(JSON_Install OFF CACHE BOOL "" FORCE)
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(nlohmann_json)

foreach(d common codec crypto tx wallet sdk)
  add_subdirectory(${YAP_ROOT}/src/${d} ${CMAKE_BINARY_DIR}/yap_${d})
endforeach()

add_executable(yap_wasm src/yap_wasm.cpp)
target_link_libraries(yap_wasm PRIVATE yap::sdk yap::tx yap::wallet yap::crypto yap::common yap::sodium
  nlohmann_json::nlohmann_json embind)
set(YAP_WASM_LINK_FLAGS
  -sMODULARIZE=1 -sEXPORT_NAME=createYapWasm -sEXPORT_ES6=1 -sENVIRONMENT=web,worker,node
  -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=33554432 -sMAXIMUM_MEMORY=4294967296
  -sSTACK_SIZE=1048576 -fexceptions -sEXPORTED_RUNTIME_METHODS=wasmMemory
  -sFILESYSTEM=0 -sASSERTIONS=0 -sDYNAMIC_EXECUTION=0)
target_link_options(yap_wasm PRIVATE ${YAP_WASM_LINK_FLAGS})
target_compile_options(yap_wasm PRIVATE -fexceptions)
