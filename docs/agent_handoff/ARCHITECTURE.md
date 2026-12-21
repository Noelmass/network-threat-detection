# System Architecture

## Overall Project Objective

**AI-Based Detection of Cyber Threats in Unidirectional IP Traffic** — a streamlined Python hackathon prototype that passively reads saved PCAP/PCAPNG captures offline via Zeek (`conn.log` and `dns.log` only), replays extracted events incrementally through four explainable rule/heuristic detectors, and streams standardized alerts, progress, and throughput metrics to a Flask + HTML/CSS/vanilla JS dashboard.

No custom ML model training, databases, authentication, React, TypeScript, Node.js, or CICFlowMeter runtime dependency are required in this architecture.

## Core Principle: Strictly Passive, Unidirectional Monitoring

All packet processing remains **100% offline** with no return path:
- **Permitted:** reading `.pcap`/`.pcapng` files; offline Zeek extraction (`-r`); incremental event replay from saved logs; heuristic detection and alert display.
- **Prohibited:** live capture/sniffing; sockets to monitored networks; Scapy `send()`/`sendp()`/`sniff()`; `tcpreplay` or packet injection; active scanning; inline blocking; payload decryption; transmitting packets.

## Active Data Flow

```text
data/raw/*.pcap|.pcapng (allow-listed, read-only, Git-ignored)
        │
        ▼
[Zeek Offline Runner]  ◄── IMPLEMENTED (src/ingestion/zeek_runner.py)
   (zeek -r <abs_pcap> LogAscii::use_json=T; reuses cached logs if present)
   Consumes ONLY conn.log and dns.log (ignores ssl.log, x509.log, etc.)
        │
        ▼
[Incremental PCAP Replay Manager]  ◄── IMPLEMENTED (src/processing/replay.py)
   (heapq.merge chronological stream, bounded chunks of 250, stop support, throughput tracking)
        │
        ▼
[DetectionEngine — EXACTLY FOUR RULE/HEURISTIC DETECTORS]  ◄── IMPLEMENTED (src/detection/)
   ├── 1. DDoS (src/detection/ddos.py — fixed-window count/sources/pkts/bytes/incomplete ratio)
   ├── 2. Botnet C2 Beaconing (src/detection/beaconing.py — interval regularity / CV)
   ├── 3. DGA Domain (src/detection/dga.py — length, entropy, digit/vowel/consonant heuristics)
   └── 4. Port Scanning (src/detection/port_scan.py — unique port/host fan-out & failed states)
        │
        ▼
[Standardized Alert Schema]  ◄── IMPLEMENTED (src/detection/models.py)
   (alert_id, timestamp UTC, flow_id, threat_class, severity, heuristic score 0-100, src/dst, evidence, rule_name, metadata)
        │
        ▼
[Flask Backend + Dark HTML/CSS/Vanilla JS Dashboard]  ◄── IMPLEMENTED (src/web/, run.py)
   (polling APIs: /api/pcaps, /api/status, /api/alerts, /api/replay/start, /api/replay/stop)
```

> **Transparency Note:** When Zeek logs are not already cached for a capture, offline Zeek extraction completes **before** incremental event replay begins. The dashboard explicitly labels the mode as **PCAP REPLAY · READ-ONLY** and distinguishes cached vs. fresh offline extraction.

## Component Status Matrix

| Component | Status | Module / Tool | Notes |
| --- | --- | --- | --- |
| Traffic corpus (`data/raw/`) | **Acquired & Verified** | 5 PCAP/PCAPNG + DGA CSV | See `docs/TRAFFIC_CORPUS.md` & `data/manifests/corpus_sources.yaml`. |
| Offline Zeek ingestion | **Implemented** | `src/ingestion/zeek_runner.py` | `/opt/zeek/bin/zeek` fallback, `-r` JSON, `conn.log` + `dns.log` only; defines `SUPPORTED_EXTENSIONS`. |
| Incremental event replay | **Implemented** | `src/processing/replay.py` | Thread-safe chunks (`chunk_size=250`), stop/terminate support, allow-listed PCAPs, CTU-Normal-20 epoch warning. |
| Four rule/heuristic detectors | **Implemented** | `src/detection/*.py` | Explainable rules, no ML training, no fabricated alerts. |
| Web dashboard | **Implemented** | `src/web/`, `run.py` | Flask `3.1.3` + dark HTML/CSS/vanilla JS UI (`.venv/bin/python run.py`). |
| Standalone PCAP utilities (`src/pcap/`) | **Removed (Obsolete)** | — | `inventory.py`, `builder.py`, `__init__.py` and their tests removed during cleanup; `SUPPORTED_EXTENSIONS` moved to `src/ingestion/zeek_runner.py`. |
| CICFlowMeter | **Optional / Unused** | `.venv` (`0.5.0`, patched) | Left untouched; no longer required in primary workflow. |
| DNS Tunnelling / Encrypted-session malware / Data Exfiltration | **Excluded** | — | Explicitly out of scope; zero placeholders or UI entries. |

## Dataset and Ground-Truth Separation

Per `AGENTS.md` Section 7:
- Original source PCAPs (`data/raw/`) must be preserved unchanged.
- Processed artifacts (`data/processed/`) must remain separate from raw source captures.
- Scenario manifests hold expected labels/categories (`scenario_name`, `expected_category`) strictly for evaluation and traceability — **never** as ML input features.
- Large PCAPs and trained model binaries stay out of Git (`.gitignore` already covers `data/raw/`, `data/processed/`, `data/sample_pcaps/`, `models/*.joblib`, `logs/`).

## Active Application Module Overview

- **`run.py`** — single-command entry point starting Flask on `127.0.0.1:5000`.
- **`src/ingestion/zeek_runner.py`** — defines `SUPPORTED_EXTENSIONS` (`{".pcap", ".pcapng"}`), resolves Zeek executable (`/opt/zeek/bin/zeek` fallback), runs offline `-r <abs_pcap> LogAscii::use_json=T`, exposes only `conn.log` and `dns.log`, and streams merged events chronologically via `heapq.merge`.
- **`src/processing/replay.py`** — allow-listed PCAP discovery (`list_available_pcaps`, `resolve_pcap_by_id`) and thread-safe chunked `ReplayManager` with start/stop controls, cached-log reuse labeling, progress/throughput metrics, and pre-2000 epoch timestamp warning.
- **`src/detection/`** — `models.py` (standardized `Alert` schema with heuristic `confidence_score` `0–100`), `ddos.py`, `beaconing.py`, `dga.py`, `port_scan.py`, and `engine.py` (`DetectionEngine`).
- **`src/web/`** — `app.py` (Flask factory), `routes.py` (`/`, `/api/pcaps`, `/api/status`, `/api/alerts`, `/api/replay/start`, `/api/replay/stop`), `templates/dashboard.html`, `static/css/style.css`, and `static/js/dashboard.js`.

### Subprocess & Filesystem Conventions
- Always use `pathlib.Path` for filesystem paths.
- Always invoke external CLI tools with `shell=False` and explicit timeouts.
- Never modify source capture files in place.
