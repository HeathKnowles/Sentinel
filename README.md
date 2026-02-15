# Sentinel

L0 (XDP) + L1 (flow table / features) + L2 (ML) pipeline for traffic analysis.

## Layout (flat)

```
Sentinel-main/
├── proxy/          # L0 — XDP / eBPF flood filter (C)
├── l1_native/      # L1 — C++ flow table, feature extraction, packet capture
├── l1/             # L2 — Python inference service (ONNX, feature contract)
├── ml_engine/      # Optional ML / training assets
└── ...
```

## Build L1 native (C++ daemon)

```bash
cd l1_native
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j
```

Produces `build/l1_daemon` (or `l1_daemon.exe` on Windows). On Linux, optional libxdp/libbpf can be linked for full XDP capture; see `l1_native/README.md`.

## Run Python L1 (inference service)

From repo root:

```bash
pip install -r l1/requirements.txt   # if needed
python -m l1.infer_service --help
```

See `l1/README.md` for schema, artifacts, and run options.

## Paths

All paths are relative to this root. No nested `Sentinel-main/Sentinel-main`; `proxy`, `l1_native`, and `l1` are at the project root.
