#!/usr/bin/env python3
"""
Build minimal production release ZIP from PRODUCTION_MANIFEST.json files_kept.
ZIP root is l1_release/ with l1/ layout. Run from repository root.
"""
from __future__ import annotations

import json
import os
import zipfile
from datetime import datetime, timezone

L1_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__)))
REPO_ROOT = os.path.dirname(L1_DIR)
MANIFEST = os.path.join(L1_DIR, "PRODUCTION_MANIFEST.json")
RELEASE_DIR = os.path.join(L1_DIR, "release")


def main() -> str:
    with open(MANIFEST) as f:
        manifest = json.load(f)
    files_kept = manifest["files_kept"]
    yyyymmdd = datetime.now(timezone.utc).strftime("%Y%m%d")
    zip_path = os.path.join(RELEASE_DIR, f"l1_production_release_{yyyymmdd}.zip")
    os.makedirs(RELEASE_DIR, exist_ok=True)

    missing = [rel for rel in files_kept if not os.path.isfile(os.path.join(L1_DIR, rel))]
    if missing:
        raise FileNotFoundError(f"Missing files_kept: {missing}")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in files_kept:
            src = os.path.join(L1_DIR, rel)
            arcname = os.path.join("l1_release", "l1", rel)
            zf.write(src, arcname)
    return zip_path


if __name__ == "__main__":
    out = main()
    print(out)
