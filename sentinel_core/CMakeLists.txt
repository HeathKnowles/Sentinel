cmake_minimum_required(VERSION 3.16)
project(sentinel_core CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Find dependencies
find_package(Threads REQUIRED)
find_package(CURL REQUIRED)

# Try to find onnxruntime
find_library(ONNXRUNTIME_LIB NAMES onnxruntime PATHS /usr/lib /usr/local/lib)
if(ONNXRUNTIME_LIB)
    message(STATUS "Found onnxruntime: ${ONNXRUNTIME_LIB}")
else()
    message(WARNING "onnxruntime not found - ML features may not work")
endif()

# Include directories
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../l1_native/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../ml_engine/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../sdncontrol/include
)

# Source files
set(SOURCES
    src/main.cpp
    src/sentinel_core.cpp
    src/ebpf_manager.cpp
    src/packet_processor.cpp
    src/ml_pipeline.cpp
    src/sdn_controller.cpp
    src/metrics_collector.cpp
    src/websocket_server.cpp
)

# Link against component libraries
add_executable(sentinel_core ${SOURCES})

# Check which libraries exist
set(LIBS_TO_LINK "")

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../l1_native/build/libl1native.so")
    list(APPEND LIBS_TO_LINK "${CMAKE_CURRENT_SOURCE_DIR}/../l1_native/build/libl1native.so")
    message(STATUS "Found l1_native library")
else()
    message(WARNING "l1_native library not found")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../ml_engine/build/libml_engine_lib.a")
    list(APPEND LIBS_TO_LINK "${CMAKE_CURRENT_SOURCE_DIR}/../ml_engine/build/libml_engine_lib.a")
    message(STATUS "Found ml_engine library")
else()
    message(WARNING "ml_engine library not found")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../sdncontrol/build/libsdn_control_lib.a")
    list(APPEND LIBS_TO_LINK "${CMAKE_CURRENT_SOURCE_DIR}/../sdncontrol/build/libsdn_control_lib.a")
    message(STATUS "Found sdncontrol library")
else()
    message(WARNING "sdncontrol library not found")
endif()

target_link_libraries(sentinel_core
    PRIVATE
    ${LIBS_TO_LINK}
    CURL::libcurl
    Threads::Threads
    pthread
    dl
    z
    usockets
)

# Link onnxruntime if found
if(ONNXRUNTIME_LIB)
    target_link_libraries(sentinel_core PRIVATE ${ONNXRUNTIME_LIB})
endif()

# Install
install(TARGETS sentinel_core DESTINATION bin)
