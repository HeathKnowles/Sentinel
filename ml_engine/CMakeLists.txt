cmake_minimum_required(VERSION 3.16)
project(ml_engine CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(ML_RELEASE_FLAGS -O3 -DNDEBUG)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND ML_RELEASE_FLAGS -march=native)
  set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

# Source files
set(ML_ENGINE_SRC
  src/types.cpp
  src/normalizer.cpp
  src/onnx_inference.cpp
  src/classifier.cpp
  src/l1_stream_reader.cpp
  src/ebpf_controller.cpp
  src/main.cpp
)

# Find dependencies
find_package(Threads REQUIRED)

# Try to find onnxruntime
find_library(ONNXRUNTIME_LIB onnxruntime PATHS /usr/lib /usr/local/lib)
find_path(ONNXRUNTIME_INCLUDE onnxruntime_cxx_api.h PATHS /usr/include /usr/local/include /usr/include/onnxruntime /usr/local/include/onnxruntime)

if(ONNXRUNTIME_LIB AND ONNXRUNTIME_INCLUDE)
  message(STATUS "Found onnxruntime: ${ONNXRUNTIME_LIB}")
  set(HAVE_ONNXRUNTIME TRUE)
else()
  message(WARNING "onnxruntime not found. ML engine will use stub implementation.")
  message(WARNING "Install: Download from https://github.com/microsoft/onnxruntime/releases")
  set(HAVE_ONNXRUNTIME FALSE)
endif()

# Try to find libbpf
find_library(LIBBPF_LIB bpf PATHS /usr/lib /usr/local/lib)
find_path(LIBBPF_INCLUDE bpf/bpf.h PATHS /usr/include /usr/local/include)

if(LIBBPF_LIB AND LIBBPF_INCLUDE)
  message(STATUS "Found libbpf: ${LIBBPF_LIB}")
  set(HAVE_LIBBPF TRUE)
else()
  message(WARNING "libbpf not found. eBPF integration will be disabled.")
  message(WARNING "Install: sudo apt install libbpf-dev (Debian/Ubuntu) or sudo pacman -S libbpf (Arch)")
  set(HAVE_LIBBPF FALSE)
endif()

# Set warning flags after dependency detection
set(ML_WARNINGS -Wall -Wextra -Wpedantic)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND ML_WARNINGS -Wconversion)
  # Note: -Wshadow and -Werror disabled when using onnxruntime due to header warnings
  if(NOT HAVE_ONNXRUNTIME)
    list(APPEND ML_WARNINGS -Wshadow -Werror)
  endif()
endif()

# Build both library and executable
set(ML_ENGINE_LIB_SRC
  src/types.cpp
  src/normalizer.cpp
  src/onnx_inference.cpp
  src/classifier.cpp
  src/ebpf_controller.cpp
)

# Build static library (for sentinel_core integration)
add_library(ml_engine_lib STATIC ${ML_ENGINE_LIB_SRC})

target_include_directories(ml_engine_lib PUBLIC 
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(HAVE_ONNXRUNTIME)
  target_include_directories(ml_engine_lib PRIVATE ${ONNXRUNTIME_INCLUDE})
  target_compile_definitions(ml_engine_lib PUBLIC HAVE_ONNXRUNTIME)
endif()

if(HAVE_LIBBPF)
  target_include_directories(ml_engine_lib PRIVATE ${LIBBPF_INCLUDE})
  target_compile_definitions(ml_engine_lib PUBLIC HAVE_LIBBPF)
endif()

target_compile_options(ml_engine_lib PRIVATE ${ML_WARNINGS} $<$<CONFIG:Release>:${ML_RELEASE_FLAGS}>)

target_link_libraries(ml_engine_lib PUBLIC Threads::Threads)

if(HAVE_ONNXRUNTIME)
  target_link_libraries(ml_engine_lib PUBLIC ${ONNXRUNTIME_LIB})
endif()

if(HAVE_LIBBPF)
  target_link_libraries(ml_engine_lib PUBLIC ${LIBBPF_LIB})
endif()

# Build executable
add_executable(ml_engine ${ML_ENGINE_SRC})

# Include directories
target_include_directories(ml_engine PRIVATE 
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(HAVE_ONNXRUNTIME)
  target_include_directories(ml_engine PRIVATE ${ONNXRUNTIME_INCLUDE})
  target_compile_definitions(ml_engine PRIVATE HAVE_ONNXRUNTIME)
endif()

if(HAVE_LIBBPF)
  target_include_directories(ml_engine PRIVATE ${LIBBPF_INCLUDE})
  target_compile_definitions(ml_engine PRIVATE HAVE_LIBBPF)
endif()

# Compile options
target_compile_options(ml_engine PRIVATE ${ML_WARNINGS} $<$<CONFIG:Release>:${ML_RELEASE_FLAGS}>)

# Link libraries
target_link_libraries(ml_engine PRIVATE Threads::Threads)

if(HAVE_ONNXRUNTIME)
  target_link_libraries(ml_engine PRIVATE ${ONNXRUNTIME_LIB})
endif()

if(HAVE_LIBBPF)
  target_link_libraries(ml_engine PRIVATE ${LIBBPF_LIB})
endif()

# Output directory
set_target_properties(ml_engine PROPERTIES 
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
)

# Install target
install(TARGETS ml_engine DESTINATION bin)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/models/model.onnx 
        DESTINATION share/sentinel/models)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/models/normalizer.json 
        DESTINATION share/sentinel/models)
