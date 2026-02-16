cmake_minimum_required(VERSION 3.16)
project(sdn_control VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Compiler flags
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -O3 -march=native")
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")

# Find dependencies
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

# Include directories
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../ml_engine/include
)

# Source files
set(SDN_CONTROL_SOURCES
    src/verdict_reader.cpp
    src/policy_engine.cpp
    src/rule_generator.cpp
    src/odl_client.cpp
    src/mitigation_cache.cpp
    src/adaptive_timeout.cpp
    src/types.cpp
)

# Create library
add_library(sdn_control_lib STATIC ${SDN_CONTROL_SOURCES})
target_link_libraries(sdn_control_lib 
    CURL::libcurl
    Threads::Threads
)

# Create executable
add_executable(sdn_control src/main.cpp)
target_link_libraries(sdn_control 
    sdn_control_lib
    CURL::libcurl
    Threads::Threads
)

set_target_properties(sdn_control PROPERTIES 
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
)

# Installation
install(TARGETS sdn_control DESTINATION bin)
