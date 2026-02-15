# Sentinel — L0 / L1 / L2 Pipeline

This project is a high-performance flow-aggregation and feature-extraction dataplane for traffic analysis and inference. It is structured as a three-layer pipeline: **L0** (capture), **L1** (flow table and features), and **L2** (inference / model). This repository contains L0 and L1 implementations; L2 is the intended consumer of the feature stream.

---

## What each layer does

- **L0 (capture)**  
  Captures packets from the network (AF_PACKET or AF_XDP). Delivers packets to the worker with minimal latency; no per-packet blocking. L0 code lives in `l1_native` (e.g. `packet_capture.cpp`, `packet_capture_xdp.cpp`) and is kept stable and isolated from L1 logic.

- **L1 (flow table and features)**  
  Aggregates packets by 5-tuple into flows, maintains a Robin Hood hash table (no table shrinkage on failure), and produces a **canonical 20-float feature vector** per flow window. L1 has a hot/cold split: the hot path touches only a compact `FlowHot` structure per packet; cold state is activated lazily and used for extended features and eviction. Evicted flows are pushed to an SPSC queue for the inference thread.  
  Implementations:
  - **l1_native** (C++): Core flow table, hashing, eviction, feature computation, and schema enforcement.
  - **l1** (Python): Optional inference service (ONNX, normalizer, logging); see `l1/README.md` for schema, artifacts, and run instructions.

- **L2 (inference / model)**  
  Expected to consume the 20-float feature vectors from L1, run the actual ML inference (e.g. ONNX or another runtime), and release slots via the safe release API when done. **L2 ML inference is not implemented in this repository.** This layer is the integration point for your model and alerting; see CONTEXT.md for the L2 developer contract.

---

## Why Robin Hood hashing

The flow table uses **Robin Hood** open-addressed hashing with **probe sequence length (PSL)**. On collision, the entry with the smaller PSL is displaced so that “richer” entries (those that have traveled farther from their home slot) stay in place. This keeps probe lengths more even and bounds worst-case lookup time. It also allows a strict **no shrinkage** policy: on insertion failure (e.g. no free slot or displacement limit), the table does not evict to make room for the new key; the new flow is dropped and existing state is unchanged.

---

## “Captain stays with the ship”

If the table cannot place a new key (capacity or displacement limit), the implementation **rejects the new flow** and returns failure. It does **not** evict an existing flow to make room for the newcomer. So under hash-flooding or collision attacks, the table size does not shrink and existing flows are not displaced by the attacker. That is what “captain stays with the ship” means here: existing valid entries are not removed to accommodate a failed insert.

---

## Threat model and guarantees

- **Threats considered:** Hash flooding and collision attacks aimed at degrading performance or forcing incorrect evictions.
- **Guarantees:**
  - **No shrinkage:** A failed insert does not cause the table to shrink or evict existing entries.
  - **No phantom failure:** If the user’s key was placed during a displacement chain, the function returns a pointer to that key even if a later step failed.
  - **No pointer corruption:** The returned pointer always refers to the slot holding the requested key (tracked via `original_slot` through loopback and multi-swap).

---

## Architecture overview

```
  +----------+     +------------------+     +----------+
  |   L0     | --> |       L1         | --> |   L2     |
  | Capture  |     | Flow table       |     | Inference|
  | (XDP/    |     | Robin Hood hash  |     | (your    |
  | AF_PACKET)     | Hot/cold split   |     | runtime) |
  |          |     | 20-float vector  |     |          |
  +----------+     +------------------+     +----------+
       |                  |                        ^
       |                  | eviction queue         | consume
       |                  v                        | release_state_index_safe
       |            [SPSC] --> inference thread --+
       |
       v
  Worker thread (find_or_create, hot update, cold stride)
```

Data flow: L0 feeds packets to the worker; the worker updates the L1 flow table (hot path) and optionally cold state (stride); evictions push flow state to the inference thread via SPSC queue; L2 consumes features and releases slots when done.

---

## Build instructions

### Native build (Ubuntu 22.04 recommended)

From repo root:

```bash
cd l1_native
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j
```

Set `L1_SCHEMA_PATH` to `l1/schema.json` (absolute or relative from your run directory), e.g.:

```bash
export L1_SCHEMA_PATH="$(pwd)/../l1/schema.json"   # from l1_native/build
```

### Docker build

From repo root:

```bash
docker build -t l1-audit .
docker run --rm -v "$(pwd)/artifacts:/workspace/artifacts" l1-audit
```

This runs the full audit (build, unit tests, TSAN run, bench, schema check) and writes logs under `artifacts/`.

### Run tests

From `l1_native/build`:

```bash
./tests/test_flow_table
./tests/test_feature_invariants
```

With TSAN (Linux, clang):

```bash
mkdir -p ../build-tsan && cd ../build-tsan
cmake -DCMAKE_BUILD_TYPE=Debug -DL1_RUN_TSAN=ON -DCMAKE_CXX_COMPILER=clang++ ..
cmake --build . -j
./tests/test_flow_table --stress-threaded --duration 30
```

### Run benchmark

From `l1_native/build`:

```bash
./bench/bench_runner --bench-concurrent --duration 60 --stride 8 --inference_queue_capacity 8192
```

Or use the repo-root script:

```bash
./run_audit.sh
```

(See `l1_native/README.md` for dependencies and more options.)

---

## What is not included

- **L2 ML inference** is not implemented in this repo. The L1 layer outputs a **sanitized 20-float feature vector** per evicted flow; L2 is responsible for running the model and calling the safe release API.
- This repository does not provide a production ONNX/model server; the Python `l1` service (see `l1/README.md`) is an example inference path and schema contract.

---

## Further reading

- **l1/README.md** — Python L1 service: 20 feature names, schema hash, schema lock, artifacts, install, run, tests.
- **l1_native/README.md** — C++ L1 native: hot/cold split, build, tests, bench, Docker audit.
- **CONTEXT.md** — Current state, Robin Hood invariants, eviction/concurrency, historical fixes, L2 developer instructions.
