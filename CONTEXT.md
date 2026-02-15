# Project Context (L0, L1, L2 handoff)

> This document captures the present state of the project (L0, the L1 work implemented) and gives a clear handoff for L2 work.

---

## Current state (as of now)

### L0 implementation summary

* Packet capture: `packet_capture.cpp` (AF_PACKET) and `packet_capture_xdp.cpp` (AF_XDP). Both call `process_ring()` and invoke the worker on each packet.
* Packet parsing (`packet_parse.cpp`) yields five-tuple and fields used for hash lookup. L0 does not block in the hot path and presents consistent `PacketInfo` to L1.

### L1 design summary

* **Hot/cold split:** Per-packet path touches only `FlowHot` (compact, cache-friendly). `FlowState` (cold) is used on eviction and in the inference thread for feature computation.
* **Robin Hood hashing:** Open addressing with PSL (probe sequence length); on collision, the entry with smaller PSL is displaced. See *Final Robin Hood invariants* below.
* **Eviction:** Idle eviction (clock-style) and capacity eviction (LRU tail). Evicted flow state is pushed to an SPSC queue; the inference thread consumes and later calls `release_state_index_safe`.
* **Schema:** Runtime schema hash check in `schema_verify.cpp`; mismatch aborts at startup.

### Final Robin Hood invariants

* **PSL ordering:** When displacing, the probing flow’s PSL is strictly greater than the current slot’s PSL before swap; displacement logic maintains this.
* **Return pointer:** The returned `FlowHot*` always corresponds to the requested key. `original_slot` is tracked through all displacements (including loopback and multi-swap).
* **No eviction on insert failure:** When the table cannot place a new key (no free slot or displacement limit), the function returns `nullptr` and does **not** call `evict_capacity_one`. So the table never shrinks on failed insert (no “table shrink DoS”).

### Generation model

* `current_generation_` is incremented per new flow; zero is skipped so `generation_id` is never 0 (0 is the sentinel for “cold not activated”).
* Each `FlowState` gets a unique `generation_id` and `slot_epoch` at allocation; `release_state_index_safe` CASes `slot_epoch` to 0 before releasing the slot (ABA and double-release protection).

### Eviction policy

* **Idle:** `evict_idle_batch(now_ts, idle_sec, max_evict, on_evict, ctx)` walks the clock and evicts flows whose last packet is older than `idle_sec`.
* **Capacity:** `evict_capacity_one(on_evict, ctx)` evicts the clock tail when a new slot is needed. Only used when `acquire_slot()` succeeds and we need to free a hot slot; not called on insert failure path.

### Concurrency model

* Per-worker FlowTable; worker thread owns the hot path (find_or_create, hot update, cold stride). Inference thread is the only consumer of the eviction queue and the only caller of `release_state_index_safe` for evicted state.
* Free list is lock-free (Treiber stack with tag|index CAS). No lock in the hot path.

### State ownership transfer rules

* Worker assigns `state_index` to a slot and may pass it to the eviction callback. Ownership of that `state_index` transfers to the inference thread when the callback is invoked. The inference thread must call `release_state_index_safe(state_index)` when done; until then, the worker must not reuse that index.

### Failure semantics

* **Insert failure (no slot or displacement limit):** Return `nullptr`; do not evict. Caller drops the packet/flow.
* **User key already placed during displacement, then later failure:** Return `&hot_[original_slot]` (no phantom failure).
* **Double-release:** Prevented by `slot_epoch` CAS in `release_state_index_safe`.

---

## What was fixed historically

The following issues have been identified and **resolved** in the current codebase:

* **Slot leak** — Correct release paths and safe API ensure every acquired state index is eventually released (by inference thread or immediate reclaim path).
* **Wrong return pointer** — `original_slot` tracking ensures the returned pointer always refers to the slot holding the requested key, including through loopback and multi-swap displacements.
* **Table shrink DoS** — The failure path when `original_slot == INVALID_SLOT` (or when no slot can be acquired) no longer calls `evict_capacity_one`; the table does not shrink under adversarial failed inserts.
* **Phantom failure** — If the user’s key was placed during a displacement chain but a later step failed, the function now returns the pointer to the user’s key instead of `nullptr`.
* **Loopback displacement bug** — When the user’s key is about to be evicted from its slot during displacement, `original_slot` is invalidated and then set correctly when the key is placed again; loopback and step reset are consistent so the returned pointer is correct.

All of the above are addressed in the current implementation.

---

## 0. Scope and safety guarantees

* **L0 (capture path)**: packet capture (AF_PACKET or AF_XDP) code is *unchanged* by the L1 work. L0 must remain stable and isolated: no changes to capture semantics, busy-poll logic, or packet parsing are necessary for the L1 handoff.
* **L1 (dataplane)** implements a hot/cold split focusing on minimal hot-path latency and correctness of extended-feature computation while surviving churn.
* **Assumptions:** NIC RSS or AF_XDP queue binding distributes flow load across worker threads; per-worker FlowTable is pinned to NUMA node.

## 1. L0 — Current proxy / capture implementation (brief)

* `packet_capture.cpp` / `packet_capture_xdp.cpp` provide two capture modes:

  * **AF_PACKET**: uses PACKET_FANOUT_CPU with the kernel ring (poll); fallback capture mode.
  * **AF_XDP**: zero-copy UMEM, one socket per RX queue; busy-poll loop, no syscalls in hot path.
* Both capture modes call `process_ring()` which invokes the worker on packet arrival.
* Packet parsing (`packet_parse.cpp`) extracts five-tuple and other basics used by the hash lookup.

L0 invariants:

* Must not block in hot path.
* Must hand packets to worker quickly (inlined small function).
* Must present consistent PacketInfo to L1.

## 2. L1 — Implemented features (what we added / hardened)

**Core dataplane / flow table**

* `FlowHot` / `FlowState` split. `FlowHot` is compact (64B–128B) and is the only structure touched per-packet in hot path.
* `find_or_create` returns `FlowHot*` and does not dereference `states_[index]` in the hot path.

**Generation-based lazy Cold activation**

* `states_[i].generation_id` assigned from `current_generation_` with a skip-zero guard: `if (++current_generation_ == 0) ++current_generation_;` to ensure generation never equals sentinel 0.
* `_pad_gen` is initialized to 0 and set to `generation_id` in `activate_and_update_cold` after `memset(cold)` — so ColdState is memset exactly once per flow, on first stride packet.
* `STATE_EXTENDED_UPDATE_STRIDE` default: 8 (sample 1/8 packets).

**Free list (Treiber) and ABA protection**

* Replaced naive free stack with an atomic `free_head_` packing `tag|index` in 64-bit, updated via CAS to prevent ABA.
* `free_count_` maintained for debug/metrics.

**Safe release API**

* `slot_epoch` atomic added per `FlowState`.
* `release_state_index_safe` performs an atomic CAS from expected epoch to 0 before calling `release_slot()` to prevent double-release / use-after-free.

**Feature invariants and ColdMin bootstrapping**

* `ColdMin` small struct (proto counters) zeroed at allocation to avoid logically impossible feature vectors.
* `flow_state_compute_features` uses cold proto counters if activated; otherwise uses hot proto counters so invariants (e.g. `syn_ratio <= tcp_ratio`) hold.

**Bench & verification**

* `run_lifecycle_bench_concurrent` spawns a real inference std::thread and the worker simulator thread so concurrency races are exercised.
* Unit tests: ABA test, double-release test, gen-wrap test, feature invariant tests.
* TSAN build target and CI workflow added to run sanity checks.

**Schema enforcement**

* `schema_verify.cpp` added. `EXPECTED_SCHEMA_HASH` constant enforced at runtime on startup; fail fast if mismatched.

## L2 developer instructions

### How features are pulled

* The **inference thread** (or equivalent L2 consumer) pulls work from the **SPSC eviction queue**. Each item carries the flow key, `state_index`, and enough context to compute features. L1 calls `flow_state_compute_features` (or equivalent) in the inference thread to fill a 20-float vector from the evicted `FlowState` (hot + cold). That vector is what L2 receives.

### Expected feature vector format

* **Length:** 20 floats.
* **Order:** Must match `l1/schema.json` and the `FEATURE_NAMES` order (see `l1/README.md`). Schema hash is `992b7f66` (canonical in `l1/schema.json`). L2 must use the same order for model input (e.g. little-endian float32 `"<20f"` if serialized).

### How inference should release slots

* After L2 has finished using the evicted flow (inference done, logging, etc.), it **must** call `release_state_index_safe(state_index)` exactly once for that eviction. That call CASes the slot’s `slot_epoch` to 0 and pushes the slot back onto the free list. Do not call `release_state_index` (internal only). Do not skip release or the table will leak slots; do not double-call or you risk use-after-free (the safe API prevents that if used correctly).

### Thread ownership contract

* **Worker thread:** Owns the flow table hot path (find_or_create, hot update, cold stride, eviction push). It must not touch state after handing it to the eviction callback.
* **Inference thread:** Owns consumption of the eviction queue and all calls to `release_state_index_safe` for evicted state. It must not touch the hot table (no find_or_create, no hot_ updates from this thread).

### What L2 must not do

* **Do not write into the hot table.** The inference thread must not call `find_or_create`, `find`, or modify `FlowHot` or the hot array. It only reads evicted state, computes features, runs inference, and calls `release_state_index_safe`.
* **Do not block the inference thread** with long-running or unbounded work if the queue can back up; design backpressure (e.g. drop or rate-limit) so the worker is not stalled.
* **Do not release a state_index** before you are done reading it; after release, that memory may be reused.

---

## 3. What L2 (inference/model) expects / should implement next

L2 is the consumer of the 20-float feature vectors produced by `flow_state_compute_features` (in inference thread). L2 must implement:

1. **ONNX / Inference Engine integration**

   * Replace the ONNX stub with a real ONNX runtime (or chosen inference runtime) call path.
   * Ensure the runtime is thread-safe or that one inference thread is dedicated per worker (1:1) as the project design suggests.
   * Ensure model input ordering matches `schema.json` and `FEATURE_SCHEMA_HASH`.

2. **Validation harness**

   * Add `l2_validator.py` that consumes recorded `FeatureMessage`s (from bench artifacts) and runs a local inference to validate outputs (e.g. false-positive/negative rates) against known test vectors.

3. **Feature normalization and consistency checks**

   * Implement input normalization (mean/std or per-feature scaling) that matches model training pipeline.
   * Add runtime assertion that features are within expected numeric ranges (no NaNs, no infinities).

4. **Model training & offline eval**

   * Use recorded traffic + synthetic attacks to retrain and validate a model with cold-hot sampling behavior considered.
   * Perform ablation: drop cold features and show degradation to demonstrate their value.

5. **Operational integration**

   * Decide on alarm interface: the inference callback currently returns a score or classification. L2 should expose a compact API to send alerts (e.g. `inference_cb(key, features) -> alert|score`) and a safe backpressure strategy (do not block the inference thread).

## 4. How L2 should proceed (concrete checklist)

* [ ] **Obtain schema.json and FEATURE_SCHEMA_HASH** — use `l1/schema.json` and `992b7f66` as canonical source.
* [ ] **Run bench lifecycle and capture feature messages** — use `--bench-concurrent` with a moderate duration (60s) to get representative features.
* [ ] **Implement inference runner** using ONNXRuntime or a C++ runtime and call it from the provided inference thread consume loop.
* [ ] **Create l2_validator.py** to validate the I/O shape and numeric ranges (should run in CI).
* [ ] **Add model tests**: unit tests that run inference on synthetic flows that exercise short and long flows. Ensure false-negative rates acceptable.
* [ ] **Performance test**: measure inference latency and ensure SPSC queue capacity is sufficient to avoid push failures under target load.
* [ ] **Operational hooks**: add metrics for inference latency, inference_processed, inference_dropped, and a simple rate-limiter for alerts.

## 5. Known trade-offs & caveats (for future engineers)

* **Sampling (stride) trade-off**: cold features are sampled (1/8). Very short flows (< stride) will have zero cold-derived features; that is expected behavior. L2 should account for this in feature handling (e.g. a feature indicating `cold_activated` may help model).
* **Generation wrap**: we skip 0 on wrap, but extremely heavy churn may wrap quickly. Documented and tested; consider 64-bit generation if you expect more than 2^32 reuses in your deployment window.
* **TSAN and cross-platform**: TSAN builds are supported on Linux with clang. Windows build is marked NON-PRODUCTION and will skip some runtime tests. CI must run on Linux.

## 6. Suggested next PRs (prioritized)

1. **L2 integration PR**: implement ONNX runtime calls and validation harness.
2. **Performance regression tests**: run perf stat on a representative machine and collect L1/L2 cache misses.
3. **Optional**: add a 64-bit generation counter if deployment churn warrants it.
4. **Housekeeping**: optionally archive `patches/` and `artifacts/` in a release branch and keep repo root clean.
