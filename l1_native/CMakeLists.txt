cmake_minimum_required(VERSION 3.16)
project(l1_native CXX C)
set(CMAKE_CXX_STANDARD 20)

set(L1_NATIVE_SRC
  src/memory_pool.cpp
  src/feature_compute.cpp
  src/flow_table.cpp
  src/eviction_queue.cpp
  src/packet_parse.cpp
  src/schema_verify.cpp
  src/daemon.cpp
  src/metrics.cpp
  src/inference_engine.cpp
  src/numa.cpp
  src/spsc_queue.cpp
  src/worker_thread.cpp
)
list(APPEND L1_NATIVE_SRC src/packet_capture_xdp.cpp src/packet_capture.cpp)

set(L1_WARNINGS -Wall -Wextra -Wshadow -Wpedantic)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND L1_WARNINGS -Wconversion)
endif()
set(L1_RELEASE_FLAGS -O3 -DNDEBUG)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND L1_RELEASE_FLAGS -march=native)
  set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
if(MSVC)
  set(L1_WARNINGS /W4 /WX)
  set(L1_RELEASE_FLAGS /O2 /DNDEBUG)
endif()

add_compile_definitions(HARDENED_BUILD)
if(ASSERT_ZERO_ALLOC_HOTPATH)
  add_compile_definitions(ASSERT_ZERO_ALLOC_HOTPATH)
endif()
option(FEATURE_FAST_MATH "Use precomputed log2 table and integer entropy in hot path" OFF)
option(ENABLE_INLINE_INFERENCE "Run inference inline in eviction path (no dedicated inference thread)" OFF)
if(FEATURE_FAST_MATH)
  add_compile_definitions(FEATURE_FAST_MATH)
endif()
if(ENABLE_INLINE_INFERENCE)
  add_compile_definitions(ENABLE_INLINE_INFERENCE)
endif()

if(ENABLE_ONNX)
  add_compile_definitions(ENABLE_ONNX)
endif()

add_library(l1native SHARED ${L1_NATIVE_SRC})
target_include_directories(l1native PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(l1native PRIVATE ${L1_WARNINGS} $<$<CONFIG:Release>:${L1_RELEASE_FLAGS}>)
if(NOT MSVC)
  target_compile_options(l1native PRIVATE -Werror)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_libraries(l1native PRIVATE pthread)
elseif(WIN32 OR MINGW)
  add_compile_definitions(L1_NATIVE_WINDOWS_NONPRODUCTION)
endif()

add_executable(l1_native_daemon src/main_daemon.cpp)
target_link_libraries(l1_native_daemon PRIVATE l1native)
target_include_directories(l1_native_daemon PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(l1_native_daemon PRIVATE ${L1_WARNINGS} $<$<CONFIG:Release>:${L1_RELEASE_FLAGS}>)
if(NOT MSVC)
  target_compile_options(l1_native_daemon PRIVATE -Werror)
endif()

add_executable(bench_runner bench/bench_main.cpp)
set_target_properties(bench_runner PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bench)
target_link_libraries(bench_runner PRIVATE l1native)
target_include_directories(bench_runner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(bench_runner PRIVATE ${L1_WARNINGS} $<$<CONFIG:Release>:${L1_RELEASE_FLAGS}>)
if(NOT MSVC)
  target_compile_options(bench_runner PRIVATE -Werror)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
add_executable(test_flow_table tests/test_flow_table.cpp)
set_target_properties(test_flow_table PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
target_link_libraries(test_flow_table PRIVATE l1native)
target_include_directories(test_flow_table PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(test_flow_table PRIVATE ${L1_WARNINGS})
target_compile_definitions(test_flow_table PRIVATE L1_TEST_HOOKS)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  option(L1_RUN_TSAN "Build tests with ThreadSanitizer" OFF)
  if(L1_RUN_TSAN)
    target_compile_options(test_flow_table PRIVATE -fsanitize=thread -g)
    target_link_options(test_flow_table PRIVATE -fsanitize=thread)
  endif()
endif()

add_executable(test_feature_invariants tests/test_feature_invariants.cpp)
set_target_properties(test_feature_invariants PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
target_link_libraries(test_feature_invariants PRIVATE l1native)
target_include_directories(test_feature_invariants PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(test_feature_invariants PRIVATE ${L1_WARNINGS})

set(CMAKE_BUILD_STATUS_FILE "${CMAKE_CURRENT_BINARY_DIR}/BUILD_STATUS.md")
add_custom_command(TARGET l1native POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E echo "# Build status" > "${CMAKE_BUILD_STATUS_FILE}"
  COMMAND ${CMAKE_COMMAND} -E echo "cmake_version: ${CMAKE_VERSION}" >> "${CMAKE_BUILD_STATUS_FILE}"
  COMMAND ${CMAKE_COMMAND} -E echo "cxx_compiler: ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}" >> "${CMAKE_BUILD_STATUS_FILE}"
  COMMAND ${CMAKE_COMMAND} -E echo "build_type: ${CMAKE_BUILD_TYPE}" >> "${CMAKE_BUILD_STATUS_FILE}"
  COMMAND ${CMAKE_COMMAND} -E echo "optimization: ${L1_RELEASE_FLAGS}" >> "${CMAKE_BUILD_STATUS_FILE}"
  COMMAND ${CMAKE_COMMAND} -E echo "lto: ${CMAKE_INTERPROCEDURAL_OPTIMIZATION}" >> "${CMAKE_BUILD_STATUS_FILE}"
  COMMAND ${CMAKE_COMMAND} -E echo "target_arch: ${CMAKE_SYSTEM_PROCESSOR}" >> "${CMAKE_BUILD_STATUS_FILE}"
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)

