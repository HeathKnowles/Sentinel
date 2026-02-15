#!/usr/bin/env bash
# Archive optional files/dirs into archive/ (no destructive deletions).
# Run from repo root.
set -e
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"
mkdir -p archive

to_archive=(
  artifacts
  patches
  l1_native/build
  l1_native/build-tsan
)
for p in "${to_archive[@]}"; do
  if [[ -e "$p" ]]; then
    echo "Archiving $p -> archive/"
    name=$(basename "$p")
    if [[ -d archive/"$name" ]]; then
      rm -rf archive/"$name"
    fi
    mv "$p" archive/ || echo "mv failed for $p"
  fi
done

# *.log at repo root
shopt -s nullglob
for f in *.log; do
  echo "Archiving $f -> archive/"
  mv "$f" archive/ || echo "mv failed for $f"
done
shopt -u nullglob

echo "Archive complete. Contents in archive/"
