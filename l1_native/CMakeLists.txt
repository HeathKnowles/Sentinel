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
  src/worker_thread.cpp
)
list(APPEND L1_NATIVE_SRC src/packet_capture_xdp.cpp src/packet_capture.cpp)

set(L1_WARNINGS -Wall -Wextra -Wshadow -Wpedantic)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND L1_WARNINGS -Wconversion)
endif()
set(L1_RELEASE_FLAGS -O3 -DNDEBUG)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  set(L1_RELEASE_FLAGS ${L1_RELEASE_FLAGS} -march=native)
  set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
if(MSVC)
  set(L1_WARNINGS /W4 /WX)
  set(L1_RELEASE_FLAGS /O2 /DNDEBUG)
endif()

add_compile_definitions(HARDENED_BUILD)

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
set_target_properties(l1_native_daemon PROPERTIES OUTPUT_NAME l1_daemon RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
target_link_libraries(l1_native_daemon PRIVATE l1native)
target_include_directories(l1_native_daemon PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(l1_native_daemon PRIVATE ${L1_WARNINGS} $<$<CONFIG:Release>:${L1_RELEASE_FLAGS}>)
if(NOT MSVC)
  target_compile_options(l1_native_daemon PRIVATE -Werror)
endif()
# Optional: for full XDP capture on Linux, find and link libxdp/libbpf (e.g. pkg_check_modules(LIBXDP libxdp))
# Current packet_capture_xdp.cpp uses syscall stub when libxdp not linked; AF_PACKET remains default.

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
