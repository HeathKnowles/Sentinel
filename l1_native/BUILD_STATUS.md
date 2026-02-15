# Build status

Generated when CMake configure and build are run. If build has not been executed, values are placeholders.

- **cmake_version:** (run `cmake --version`)
- **cxx_compiler:** (run `g++ --version` or `clang++ --version`)
- **build_type:** Release
- **optimization:** -O3 -march=native -DNDEBUG (GNU/Clang) or /O2 /DNDEBUG (MSVC)
- **compiler_flags:** -Wall -Wextra -Wshadow -Wpedantic -Wconversion (GNU/Clang), /W4 /WX (MSVC), -Werror
- **lto:** true (GNU/Clang when INTERPROCEDURAL_OPTIMIZATION)
- **target_arch:** (CMAKE_SYSTEM_PROCESSOR)
- **hardened_build:** HARDENED_BUILD defined
- **assert_zero_alloc_hotpath:** ASSERT_ZERO_ALLOC_HOTPATH when -DASSERT_ZERO_ALLOC_HOTPATH=ON
- **binary_size_bench_runner:** (bytes, after build)
- **symbols_count:** (run `nm -C build/bench_runner 2>/dev/null | wc -l` on Linux)
