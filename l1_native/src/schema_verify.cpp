/*
 * Schema hash verification: compare file "hash" to EXPECTED_SCHEMA_HASH. No schema.json modification.
 */
#include <l1_native/schema_verify.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

namespace l1_native {

bool verify_schema_hash_from_file(const char* schema_path, bool strict) {
    if (!schema_path || schema_path[0] == '\0') {
        if (strict) {
            std::fprintf(stderr, "L1 schema verify: L1_SCHEMA_PATH empty and strict=true; abort.\n");
            std::abort();
        }
        return true;
    }
    std::ifstream f(schema_path);
    if (!f) {
        if (strict) {
            std::fprintf(stderr, "L1 schema verify: cannot open '%s'; abort.\n", schema_path);
            std::abort();
        }
        return true;
    }
    std::stringstream buf;
    buf << f.rdbuf();
    std::string content = buf.str();
    const char* key = "\"hash\":\"";
    std::size_t pos = content.find(key);
    if (pos == std::string::npos) {
        if (strict) {
            std::fprintf(stderr, "L1 schema verify: no \"hash\" in '%s'; abort.\n", schema_path);
            std::abort();
        }
        return false;
    }
    const char* start = content.c_str() + pos + std::strlen(key);
    if (std::strncmp(start, EXPECTED_SCHEMA_HASH, 8) != 0) {
        if (strict) {
            std::fprintf(stderr, "L1 schema verify: hash mismatch expected=%s got=%.8s; abort.\n", EXPECTED_SCHEMA_HASH, start);
            std::abort();
        }
        return false;
    }
    return true;
}

void verify_schema_hash_startup(bool strict) {
    const char* path = std::getenv("L1_SCHEMA_PATH");
    if (!path || path[0] == '\0')
        path = "schema.json";
    verify_schema_hash_from_file(path, strict);
}

} // namespace l1_native
