#pragma once

/*
 * L2 schema contract: expected schema hash must match l1/schema.json (or FEATURE_SCHEMA_HASH from Python).
 * No modification to schema.json. Runtime verification only.
 */
namespace l1_native {

/** Expected hash (first 8 hex chars of SHA256 of canonical feature name list). Must match l1/feature_extractor.py FEATURE_SCHEMA_HASH. */
static constexpr const char EXPECTED_SCHEMA_HASH[] = "c11072cf";
static_assert(sizeof(EXPECTED_SCHEMA_HASH) == 9, "EXPECTED_SCHEMA_HASH must be 8 hex chars");

/**
 * Verify schema hash from file. Reads path (e.g. l1/schema.json), parses "hash" field, compares to EXPECTED_SCHEMA_HASH.
 * Returns true if match or path empty/missing (skip check). Returns false on mismatch.
 * If strict and mismatch or read error: calls std::fprintf(stderr,...) and std::abort().
 */
bool verify_schema_hash_from_file(const char* schema_path, bool strict);

/**
 * Verify schema hash at startup. Uses getenv("L1_SCHEMA_PATH") or default "schema.json" (cwd).
 * Call from daemon init and from tests. On strict mismatch, aborts.
 */
void verify_schema_hash_startup(bool strict);

} // namespace l1_native
