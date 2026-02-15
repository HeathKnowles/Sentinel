# Structured summary

## 1. Build status summary

- CMake: not in PATH in this environment; build not executed.
- Compiler: g++ (MinGW) detected at C:\MinGW\bin\g++.exe; cmake required to build.
- BUILD_STATUS.md: present in l1_native/ with placeholder keys; populated when `cmake --build` runs (see CMakeLists.txt POST_BUILD).

## 2. Compiler flags used

- Release: `-O3 -march=native -DNDEBUG` (GNU/Clang); `/O2 /DNDEBUG` (MSVC).
- Warnings: `-Wall -Wextra -Wshadow -Wpedantic -Wconversion` (GNU/Clang); `/W4 /WX` (MSVC).
- Treat warnings as errors: `-Werror` (non-MSVC).
- Definitions: `HARDENED_BUILD`; `ASSERT_ZERO_ALLOC_HOTPATH` when `-DASSERT_ZERO_ALLOC_HOTPATH=ON`; `ENABLE_ONNX` when `-DENABLE_ONNX=ON`.

## 3. Binary size

- N/A (build not run). After build: size of `build/bench_runner` and `build/libl1native.so` / `build/l1_native_daemon`.

## 4. PPS achieved (synthetic)

- N/A (build not run). Run `build/bench_runner`; first line reports "throughput: N packets in X s -> Y Mpps".

## 5. Memory at 1M flows

- Estimate: slots 1M * sizeof(FlowEntry) ≈ 40 MiB; states 1M * sizeof(FlowState) ≈ 1172 MiB; free_stack 4 MiB; total ≈ 1216 MiB. Measured: N/A (build not run).

## 6. Memory at 5M flows

- Estimate: slots ≈ 191 MiB; states ≈ 5860 MiB; free_stack ≈ 20 MiB; total ≈ 6071 MiB. Measured: N/A (build not run).

## 7. Metrics sample output

```json
{"ring_packets_total":0,"ring_packets_processed":0,"ring_packets_dropped":0,"active_flows":0,"evictions_total":0,"evictions_idle":0,"evictions_capacity":0,"packets_per_second":0,"flows_per_second":0,"average_batch_size":0.00,"flowtable_memory_bytes":0,"peak_state_count":0}
```

(Emitted by daemon every 2s when metrics are wired; above is zero state.)

## 8. Remaining architectural gaps

- ONNX: stub only; ENABLE_ONNX builds stub, no real inference.
- Multi-core: one capture, N FlowTables, round-robin packets; no per-RX-queue binding, no lock-free queue.
- LTO: enabled in CMake for GNU/Clang; symbol count not measured.
- Build verification: requires cmake in PATH; no CI gate.
- Government-readiness: no FIPS/audit; metrics and hardening in place.
