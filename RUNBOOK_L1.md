# L1 Runbook — Commands to Reproduce Locally

Run all commands from the **repository root** (`Sentinel-main/`).

## 1. Install dependencies

```bash
pip install -r l1/requirements.txt
```

If you use `uv` or project venv:

```bash
uv pip install -r l1/requirements.txt
```

## 2. Train the model (synthetic fallback if no dataset)

```bash
python l1/train_model.py --out l1/artifacts
```

Optional: use a CIC-DDoS dataset directory if you have it:

```bash
python l1/train_model.py --data /path/to/cic-ddos-dir --out l1/artifacts
```

Expected outputs: `l1/artifacts/model.pkl`, `l1/artifacts/normalizer.json`, and optionally `l1/artifacts/model.onnx`.

## 3. Run unit tests

```bash
python l1/tests/test_feature_extraction.py
```

## 4. Benchmark inference latency

```bash
python l1/tests/bench_latency.py
```

Check `l1/artifacts/latency_report.json` for p50/p95/p99 (ms).

## 5. Run inference daemon (with controller)

**Linux with XDP/BPF (e.g. Ubuntu, root):**

```bash
sudo python l1/infer_service.py --iface lo --model l1/artifacts/model.pkl --threshold 0.8 --window-ms 100
```

Leave this running in one terminal.

**Second terminal — generate attack traffic:**

```bash
# Option A: synthetic (scapy)
python l1/tests/generate_attack.py --target 127.0.0.1 --src 192.168.99.100 --duration 5

# Option B: hping3 (if installed)
sudo hping3 --flood -S -p 80 127.0.0.1
```

**Verify blacklist (in a third terminal or after stopping infer_service):**

```bash
cd proxy && sudo python controller.py -i lo --list-rules
```

Expect the attacker IP (e.g. `192.168.99.100`) to appear as DROP within ~10s.

**Monitor drops:**

```bash
cd proxy && sudo python controller.py -i lo --monitor
```

## 6. Test mode (pcap, no controller)

If you have a pcap file:

```bash
python l1/infer_service.py --test-mode /path/to/sample.pcap --no-controller --model l1/artifacts/model.pkl
```

## 7. Generate L1 report

```bash
python l1/scripts/generate_report.py
```

This writes `l1/artifacts/report.json` with test accuracy, latency percentiles, and files created. If the script is missing, you can build the report manually from `l1/artifacts/train_report.json` and `l1/artifacts/latency_report.json`.

## Summary checklist

| Step | Command | Expected |
|------|---------|----------|
| 1 | `pip install -r l1/requirements.txt` | No errors |
| 2 | `python l1/train_model.py --out l1/artifacts` | model.pkl, normalizer.json |
| 3 | `python l1/tests/test_feature_extraction.py` | OK |
| 4 | `python l1/tests/bench_latency.py` | latency_report.json |
| 5 | `sudo python l1/infer_service.py --iface lo ...` + attack | decisions.log, blacklist updated |
| 6 | `python l1/scripts/generate_report.py` | report.json |

## No proxy changes

Confirm no edits under `proxy/`:

```bash
git diff proxy/
# or
git status proxy/
```

Should show no modified files.
