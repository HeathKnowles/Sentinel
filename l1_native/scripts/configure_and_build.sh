#!/bin/sh
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$PROJECT_ROOT/build"

if ! command -v cmake >/dev/null 2>&1; then
  for p in /usr/local/bin/cmake /usr/bin/cmake; do
    if [ -x "$p" ]; then PATH="$p:$PATH"; break; fi
  done
fi
command -v cmake >/dev/null 2>&1 || { echo "cmake not found"; exit 1; }
command -v g++ >/dev/null 2>&1 || command -v clang++ >/dev/null 2>&1 || { echo "g++/clang++ not found"; exit 1; }

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
cmake "$PROJECT_ROOT" -DCMAKE_BUILD_TYPE=Release -DASSERT_ZERO_ALLOC_HOTPATH=ON "$@"
cmake --build . --config Release
if [ -f BUILD_STATUS.md ]; then
  cp BUILD_STATUS.md "$PROJECT_ROOT/BUILD_STATUS.md"
fi
