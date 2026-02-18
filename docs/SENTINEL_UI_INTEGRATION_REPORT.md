# Sentinel-UI Integration Report: Feasibility & Backend Analysis

**Scope:** Explore integrating `sentinel-ui` (BAW2M dashboard) with the **Sentinel** GitHub repo (L0–L2 pipeline). No code changes; analysis and recommendations only.

**Context:** Sentinel = L0 (XDP) + L1 (flow/features) + L2 (ML inference). The UI is a React app that currently uses mock/Supabase Edge Function data. This report maps UI ↔ pipeline, identifies what can be added/removed, and whether a backend is required and how to implement it.

---

## Part 1: Sentinel Repo Structure (Verified)

### 1.1 Directory Layout

```
Sentinel-main/
├── proxy/              # L0 — XDP / eBPF flood filter (C + Python controller)
├── l1_native/          # L1 — C flow table, 20-feature extraction, packet capture
├── l1/                 # L1 Python bridge — infer_service (ONNX), feature_extractor, schema
├── ml_engine/          # L2 — C ONNX inference, eBPF blacklist, verdict logging
├── main.py             # Stub (Hello from sentinel)
├── pyproject.toml      # Python deps (bcc, click, psutil, pyyaml, rich)
└── docs/               # (this report)
```

**No L3/L4** in the repo; documentation and code refer only to L0, L1, L2.

### 1.2 Data Flow (Current Pipeline)

```
NIC → [L0 XDP] → packets → [L1 C daemon] → 93-byte L1Output (stdout)
                                                    ↓
                    [L1 infer_service OR ml_engine] ← stdin
                                                    ↓
                    ONNX inference → verdict (benign/malicious)
                                                    ↓
                    - Python: controller.add_ip_rule() → eBPF blacklist
                    - Python: log to l1/logs/decisions.log (ts, src_ip, verdict, confidence, action, schema_hash)
                    - C ml_engine: log to ml_engine/logs/verdicts.jsonl (full L1Output + verdict, confidence, latency)
```

### 1.3 What the Repo Exposes Today (No HTTP API)

| Source | Data | Format |
|--------|------|--------|
| **l1/logs/decisions.log** | Per-flow decisions (Python infer_service) | JSONL: ts, src_ip, verdict, confidence, action, schema_hash |
| **ml_engine/logs/verdicts.jsonl** | Per-flow verdicts (C ml_engine) | JSONL: timestamp_us, src_ip, dst_ip, ports, protocol, verdict, confidence, inference_latency_us |
| **proxy controller** | XDP mode, IP rules, stats | Python API only (CLI: controller.py -i eth0 -m 2, --list-rules, --monitor); no HTTP |
| **L1 feature extractor** | 20-feature vectors | JSON export (e.g. --out-json) for training; not a live API |
| **L1 schema** | Feature names & hash | l1/schema.json, l2_expected_schema.json (hash c11072cf) |

**Conclusion:** The pipeline is **stdin/stdout + file logs + local Python/BPF**. There is **no REST or WebSocket API** in the repo.

---

## Part 2: Sentinel-UI (BAW2M) Structure

### 2.1 UI Layout (Core — Keep Unchanged)

- **Framework:** React + Vite, TypeScript, Tailwind, shadcn/ui, React Router.
- **Auth:** Supabase Auth (Auth.tsx, ProtectedRoute, useAuth).
- **Layout:** DashboardLayout with sidebar: Overview (/), Traffic Analysis (/traffic), Decision Engine (/decision), Mitigation Control (/mitigation), Settings (/settings).
- **Branding:** “BAW2M” (Behavior-Aware DDoS Detection & Adaptive Mitigation).

### 2.2 Data Source (Current)

- **ddosApi** (`src/services/ddosApi.ts`): Single client that can use:
  - **Mock:** Supabase Edge Function `ddos-api` (Deno), returning simulated metrics, explanations, events, mitigations, simulation controls.
  - **Local backend:** `http://localhost:8000` (FastAPI) when `useMock: false`.
- **useDDoSMetrics:** Polls getMetrics(), getExplanation(), getFeatureImportance(), getSimulationStatus() at 1s interval.

### 2.3 API Surface the UI Expects (from ddosApi + Edge Function)

| Endpoint | Purpose | Used by UI |
|----------|---------|------------|
| GET /metrics | Current traffic metrics (pps, bps, connections, unique_ips, risk_score, mitigation_state) | Dashboard KPIs, risk |
| GET /metrics/history | Time series of metrics | TrafficChart (could use) |
| GET /explain | Latest decision, top features, classification, risk_score | Decision Engine, explainability |
| GET /explain/features | Feature importance list | FeatureImportanceChart |
| GET /events | Detection/mitigation events | Timeline / activity |
| GET /mitigation/active | Active blocks/rate-limits with IP, reason, expiry | Mitigation Control |
| GET /mitigation/stats | Counts (active_rate_limits, active_blocks, total_active, dry_run) | Mitigation stats |
| POST /mitigation/release | Release IP from mitigation | Mitigation Control |
| GET /baseline | Baseline avg_pps, avg_bps, etc. | (Optional) |
| GET/POST /config/thresholds | monitor_threshold, rate_limit_threshold | Settings |
| POST /simulate/ddos, /simulate/flash-crowd, /simulate/stop | Simulation control | Traffic + Decision (simulation toggles) |
| GET /simulate/status | is_active, type, duration | useDDoSMetrics |
| GET /health | Health/version | Health check |

---

## Part 3: Mapping UI ↔ Sentinel (L0–L2)

### 3.1 What Can Be Implemented With Real Data (No Backend Yet)

Conceptually, the following map to **existing or derivable** Sentinel outputs:

| UI need | Sentinel source | Notes |
|--------|------------------|--------|
| **Traffic rate (pps)** | Aggregate from L1 flows or L0 stats | L1: flow_packets_per_s per flow → need aggregation. L0: controller.get_stats() has total_packets, total_dropped. |
| **Bytes per second** | flow_bytes_per_s aggregated | From L1 20-feature schema. |
| **Active connections / unique IPs** | Flow count / unique src_ip from L1 | L1 daemon has flow table; not exposed today except via logs. |
| **Risk score / classification** | Verdict + confidence from decisions.log or verdicts.jsonl | Direct mapping. |
| **Mitigation state** | Whether controller is in blacklist mode + count of blocked IPs | controller.get_stats() (blacklist_drops), list_rules(). |
| **Latest decision + reasons** | Last line(s) of decisions.log / verdicts.jsonl | Parse last N lines; “reasons” would be synthetic (e.g. “confidence > threshold”) unless you add explainability in L2. |
| **Feature importance** | Not in repo | Model-dependent; could use fixed list from L1 feature names or add SHAP/LIME later. |
| **Events timeline** | decisions.log / verdicts.jsonl | Each decision = one event (detection/mitigation). |
| **Active mitigations** | controller.list_rules() for DROP entries | IP, action=block; expiry not in current controller (you’d add or assume “until removed”). |
| **Release IP** | controller.remove_ip_rule(ip) | Already supported by proxy controller. |
| **Thresholds** | infer_service --threshold, --uncertainty-threshold; ml_engine config.json | Read from config file or env; no in-memory API today. |
| **Simulation** | Not in pipeline | Optional: inject synthetic traffic or toggle “demo mode” in backend only. |

### 3.2 What Is Unnecessary or Irrelevant for Sentinel (L0–L2)

- **CDN Nodes / “12/12 Active”** — Sentinel has no CDN; remove or replace with “XDP/L1/L2 status” (e.g. process health).
- **Flash crowd vs DDoS simulation** — Pipeline has no built-in traffic simulator; either remove simulation or drive it only from backend (e.g. mock data for demos).
- **Geographic blocking / Geo-blocking** — Not in L0/L1/L2; remove from Settings or mark “Future” unless you add it later.
- **Email/SMS/Webhook notifications** — Not implemented in repo; keep as UI-only placeholders or implement in backend later.
- **Model version selector (v3.2.1, etc.)** — Repo has one model path; can show “current model” from config, not multiple selectable versions unless you add versioning.
- **Training Data stats (2.4M samples, etc.)** — Not in repo; remove or replace with “Model: onnx from l1/artifacts” and “Schema: c11072cf”.
- **GPU usage** — ml_engine/infer_service are CPU; remove or show “N/A” / “CPU”.
- **Whitelist/Blacklist management in Settings** — Blacklist is in eBPF (controller); whitelist exists in XDP modes. Backend can expose list_rules + add/remove; UI already has IP list UX.

### 3.3 What Can Be Added to the UI (Value for Sentinel)

- **Pipeline status:** “L0 XDP loaded”, “L1 daemon connected”, “L2 inference running” (from backend health/status).
- **Schema / contract:** Show “Feature schema: c11072cf” and link to L2_HANDOFF.md or schema.json.
- **Live log tail:** Last N verdicts/decisions (from verdicts.jsonl / decisions.log) with filters (verdict, IP).
- **XDP stats:** Total packets, dropped, SYN/UDP/ICMP/rate-limit/blacklist drops (from controller.get_stats()).
- **Confidence threshold:** Current threshold and, if you add it, uncertainty threshold (from config or backend).
- **Feature list:** Show the 20 feature names (from l1/schema.json) and optionally last-seen feature vector (if you expose it).
- **Release IP (mitigation):** Already in UI; backend can call controller.remove_ip_rule(ip).

---

## Part 4: Do You Need a Backend?

### 4.1 Short Answer: **Yes**

- The Sentinel pipeline **does not expose HTTP or WebSockets**. The UI expects REST endpoints (metrics, explain, events, mitigation, config, simulation, health).
- File logs (decisions.log, verdicts.jsonl) and the Python controller are **not** directly callable from a browser. You need a process that:
  - Reads logs and/or talks to the controller and/or aggregates L1/L2 state.
  - Exposes a REST (or WebSocket) API that matches (or adapts to) what the UI expects.

So **you need a backend** to connect the existing UI to the existing pipeline.

### 4.2 Why Not “No Backend”?

- **“Can the UI call Supabase and leave pipeline as-is?”** — Only with **mock** data (current Edge Function). Real metrics, verdicts, and mitigations live in the pipeline and logs, not in Supabase.
- **“Can we run the pipeline in the browser?”** — No: L0/L1/L2 are native (C, eBPF) and Python with BPF; they must run on the host.
- **“Can we use Supabase Realtime + something pushing to Supabase?”** — You could have a **backend** (or a small script) that tails logs and writes to Supabase; that still **is** a backend. The UI would then read from Supabase instead of calling localhost:8000. Either way, a server-side component is required to bridge pipeline → UI.

### 4.3 Backend Responsibilities (Recommended)

| Responsibility | Implementation |
|----------------|----------------|
| **Metrics** | Tail `decisions.log` and/or `verdicts.jsonl`; aggregate per-window (e.g. last 1s/5s): count flows, sum bytes, unique IPs, avg/max confidence. Optionally read L0 stats from controller.get_stats() if backend runs with access to BPF. |
| **Explain / latest decision** | Last record from decisions.log or verdicts.jsonl; map to UI’s explanation format (classification, risk_score, reasons as synthetic or from future L2 explainability). |
| **Feature importance** | Return fixed list from l1/schema.json (FEATURE_NAMES) or from a small config; optional: real importance from model later. |
| **Events** | Last N lines of decisions.log/verdicts.jsonl as “events” (type=detection/mitigation, timestamp, IP, action). |
| **Mitigation: active list** | Call controller.list_rules(), filter action=DROP, return as list with IP, action, reason (e.g. “ML verdict”), expiry if you add it. |
| **Mitigation: release IP** | Call controller.remove_ip_rule(ip). |
| **Mitigation stats** | From list_rules() + get_stats(): active_blocks, total_dropped, etc. |
| **Config/thresholds** | Read l1/infer_service args or ml_engine/config.json; GET. Optionally POST to update config file and signal process to reload (e.g. SIGHUP if you add it). |
| **Simulation** | Optional: backend-only “demo mode” that returns mock metrics/explain; or leave UI with Supabase mock for demos. |
| **Health** | Return 200 + { status, name, version }; optional: “L0/L1/L2” status by checking process or log freshness. |

### 4.4 How to Implement the Backend

**Option A — FastAPI (recommended for flexibility)**  
- **Location:** New directory e.g. `sentinel_api/` or `backend/` in the repo (or separate repo).  
- **Endpoints:** Implement the same paths as the Supabase Edge Function (`/metrics`, `/metrics/history`, `/explain`, `/explain/features`, `/events`, `/mitigation/active`, `/mitigation/stats`, `/mitigation/release`, `/config/thresholds`, `/health`; optional `/simulate/*`).  
- **Data:**  
  - Tail `l1/logs/decisions.log` and/or `ml_engine/logs/verdicts.jsonl` (with file path config).  
  - Optional: spawn or connect to proxy controller (e.g. Python controller imported or subprocess) to get stats and list/add/remove rules. If backend runs on same host with same privileges, it can use the existing controller API.  
- **CORS:** Allow the UI origin (e.g. localhost:5173, or your deployed UI).  
- **Auth:** Optional: API key or JWT; UI already has Supabase Auth so you could validate Supabase JWT in FastAPI.  
- **Deploy:** Run on same host as pipeline (e.g. `uv run python -m sentinel_api` or `uvicorn`) so it can read logs and, if desired, control the controller.

**Option B — Thin adapter + Supabase**  
- Backend only tails logs and pushes aggregated metrics/events to Supabase (e.g. tables or Realtime).  
- UI keeps using Supabase (and optionally Edge Functions) to read that data.  
- Mitigation (release IP, list rules) still requires something that can call the controller; that could be another Edge Function that calls a small local service, or a small local HTTP server that the UI calls for “control” only.

**Option C — Extend existing Python (infer_service)**  
- Add an HTTP server (e.g. FastAPI or Flask) **inside** the same process as infer_service, or a separate process that only reads what infer_service writes.  
- Not recommended to block inference loop with HTTP; better a **separate** process (Option A) that only reads logs and optionally talks to controller.

**Recommendation:** **Option A (FastAPI backend)** in the repo (or alongside it), reading logs + controller, exposing the API the UI already expects. Keep the **core UI unchanged**; only switch `useMock` to `false` and set `localUrl` to the backend (e.g. `http://localhost:8000`).

---

## Part 5: Summary Tables

### 5.1 UI Pages vs Sentinel Relevance

| Page | Keep as-is (core UI) | Connect to real data | Remove or simplify |
|------|----------------------|----------------------|---------------------|
| **Overview** | Layout, KPIs, RiskGauge, TrafficChart, System Health | Traffic rate, connections, risk from logs + controller; “ML Engine” = L2 status | “CDN Nodes” → “Pipeline status”; “Uptime” can be process uptime |
| **Traffic Analysis** | Layout, charts, simulation toggle | TrafficChart from /metrics/history; Protocol/Top IPs if backend exposes | Simulation: backend demo mode or remove |
| **Decision Engine** | Layout, DecisionPanel, FeatureImportanceChart, ExplanationBox | /explain from logs; feature names from schema | Model perf (accuracy/F1) → “Current model” only; Training data stats remove; GPU → CPU/N/A |
| **Mitigation Control** | Layout, timeline, auto-mitigation toggle, quick actions | Timeline from events; active list from controller; Release IP → controller.remove_ip_rule | “Block all / Global rate limit” can call controller in future |
| **Settings** | Layout, cards, toggles | Thresholds from config; whitelist/blacklist from controller (list/add/remove) | Geo-blocking, notifications: remove or “Coming soon” |

### 5.2 Backend: Yes/No and How

| Question | Answer |
|----------|--------|
| **Is a backend needed?** | **Yes.** Pipeline has no HTTP API; UI expects one. |
| **Why?** | To read logs, optionally talk to the controller, and expose REST (or push to Supabase) for the UI. |
| **How?** | Add a FastAPI (or similar) service that tails decisions.log/verdicts.jsonl, aggregates metrics, exposes /metrics, /explain, /events, /mitigation/*, /config/thresholds, /health; optionally integrates with proxy controller for rules and stats. |
| **Where?** | New module in repo (e.g. `sentinel_api/` or `backend/`) or separate repo; run on same host as L1/L2. |

### 5.3 Repo Structure Verification (Summary)

- **L0:** proxy/ (XDP C + Python controller) — verified.  
- **L1:** l1_native/ (C daemon, 20 features), l1/ (Python infer_service, feature_extractor, schema c11072cf) — verified.  
- **L2:** ml_engine/ (C ONNX, eBPF, verdicts.jsonl) — verified.  
- **No L3/L4** in code or docs.  
- **No existing HTTP API** in the repo; only stdin/stdout, files, and Python/BPF API.

---

## Part 6: Recommended Next Steps (No Code Written Here)

1. **Keep sentinel-ui core UI unchanged** (layout, routes, components, branding).  
2. **Add a FastAPI backend** that implements the same contract as the UI’s ddosApi (or a subset) and:  
   - Reads `l1/logs/decisions.log` and/or `ml_engine/logs/verdicts.jsonl`.  
   - Optionally uses proxy controller for stats and IP rules (list, add, remove).  
   - Serves /health, /metrics, /explain, /events, /mitigation/active, /mitigation/release, etc.  
3. **In the UI:** Point ddosApi to the backend (`useMock: false`, `localUrl: http://localhost:8000` or your deployed URL).  
4. **Trim or relabel** UI elements that have no Sentinel counterpart (CDN, geo-blocking, simulation unless backend supports it, training data stats, GPU).  
5. **Add Sentinel-specific touches** (pipeline status, schema hash, XDP stats, live verdict tail) in the same UI structure.

This report is for planning only; no edits were made to the sentinel-ui or Sentinel codebases.
