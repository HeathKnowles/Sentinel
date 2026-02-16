# L1 Native — C++ flow table and feature extraction

High-performance flow table (Robin Hood hashing), 20-feature extraction, and packet capture (AF_PACKET / AF_XDP stub). Bridges L0 (capture) and L2 (inference).

## Build

From repo root:

```bash
cd l1_native
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j
```

Set `L1_SCHEMA_PATH` to `l1/schema.json` when running tests or bench.

## Layout

- `include/l1_native/` — public headers (flow_table, feature_compute, packet_capture, etc.)
- `src/` — implementation (flow_table.cpp, feature_compute.cpp, packet_capture.cpp, worker_thread.cpp, …)
- `CMakeLists.txt` — builds `l1native` shared library and executable **`l1_daemon`** (output name).

**XDP:** `packet_capture_xdp.cpp` is the priority capture path. The current build uses a syscall-based stub when libxdp/libbpf are not linked; for full XDP on Linux, add `pkg_check_modules(LIBXDP libxdp)` and `target_link_libraries(l1native PRIVATE ${LIBXDP_LIBRARIES})` in CMakeLists.txt. AF_PACKET remains the default when XDP is unavailable.

## Schema

Feature order matches `l1/schema.json` (hash `c11072cf`). See `../l1/README.md` for the bridge documentation and `../l1/L2_HANDOFF.md` for L2 developer instructions.
