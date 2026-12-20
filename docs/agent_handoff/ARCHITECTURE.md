# System Architecture

## Overall Project Objective

The **Network Threat Detection System** is a Python-based, strictly passive, AI-powered analysis pipeline for controlled network capture files (PCAP/PCAPNG). It extracts metadata and flow features offline, scores events for suspicious behavior using classical machine learning, persists alerts in SQLite, and visualizes detections in a Streamlit + Plotly dashboard.

**Do not introduce React, TypeScript, Node.js, or alternative application architectures.**

## Core Principle: Strictly Passive Monitoring

All packet creation, manipulation, and analysis must remain **100% offline**:

- **Permitted:** reading `.pcap`/`.pcapng` files; creating synthetic packet files offline with Scapy `wrpcap()`/`wrpcapng()`; offline processing via TShark, Capinfos, Editcap, Mergecap, Zeek, and CICFlowMeter; event replay inside the application pipeline.
- **Prohibited:** live packet capture/sniffing; opening network sockets; Scapy `send()`, `sendp()`, or live `sniff()`; `tcpreplay` or packet injection; active network scanning; payload decryption; transmitting packets onto any network.

## High-Level Data Flow

```text
Traffic Corpus / Controlled Source PCAPs (data/raw/, Git-ignored)  ◄── ACQUIRED & VERIFIED (see docs/TRAFFIC_CORPUS.md)
        │
        ▼
[PCAP Inventory & Validation]  ◄── IMPLEMENTED (src/pcap/inventory.py)
        │
        ▼
[Offline PCAP Builder + JSON Manifest]  ◄── IMPLEMENTED (src/pcap/builder.py)
        │  (Editcap timestamp offsets + Mergecap -> PCAPNG + separate manifest)
        ▼
[Offline Traffic Extraction]  ◄── PLANNED (NEXT TECHNICAL STAGE)
   ├── Zeek (conn metadata + DNS events for DGA only; no separate TLS features)
   └── CICFlowMeter (bidirectional flow CSVs for DDoS & Port Scanning)
        │
        ▼
[Event Normalisation]  ◄── PLANNED
        │
        ▼
[Feature Engineering (Pandas / NumPy)]  ◄── PLANNED (no ground-truth labels as features!)
        │
        ▼
[Detection Modules — EXACTLY FOUR IN SCOPE]  ◄── PLANNED
   ├── 1. DDoS Detection (statistical flow-window + ML if matched labelled features)
   ├── 2. Botnet C2 Beaconing Detection (inter-arrival, CV, destination consistency)
   ├── 3. DGA Domain Detection (char TF-IDF n-grams + Logistic Regression; entropy support)
   └── 4. Port Scanning Detection (port/host fan-out, failed conns, optional RF)
        │
        ▼
[Alert Engine]  ◄── PLANNED
        │
        ▼
[Offline Event Replay]  ◄── PLANNED (structured events, NOT raw packets; relative ts for CTU-Normal-20)
        │
        ▼
[SQLite Alert Store]  ◄── PLANNED (stdlib sqlite3)
        │
        ▼
[Streamlit + Plotly Dashboard]  ◄── PLANNED
```

## Final Detection Scope

### In Scope (Exactly Four Detection Modules)
1. **DDoS Detection** — Primary: CIC-IDS2017 Friday PCAPNG + compatible labelled flow dataset (if acquired). Statistical flow-window analysis + ML only when labelled training features match runtime features.
2. **Botnet C2 Beaconing Detection** — Primary: CTU-13 Scenario 42; supplementary: CTU Mixed Capture 1 (and clearly labelled synthetic event fixtures for unit logic). Inter-arrival intervals, coefficient of variation, destination consistency. Must verify periodic behaviour in real captures before claiming validation.
3. **DGA Domain Detection** — Primary: DGA Domains Sample CSV (character-level TF-IDF n-grams + Logistic Regression; entropy as supporting evidence). Benign DNS reference: CTU Normal DNS. Keep CSV training separate from packet-level testing.
4. **Port Scanning Detection** — Primary: CIC-IDS2017 Friday PCAPNG + compatible labelled flow dataset (if acquired). Destination-port/host fan-out, unsuccessful connections, flow statistics; statistical detection + optional Random Forest if runtime features match.

### Out of Scope / Excluded (Do NOT Implement)
- **DNS Tunnelling** — EXCLUDED (no placeholders, models, detectors, or dashboard entries).
- **Malware Inside Encrypted Sessions** — EXCLUDED (no TLS/encrypted-session detection features).
- **Data Exfiltration** — EXCLUDED.
- **CIC-Bell-DNS-EXF-2021** — DEFERRED (do not download or use).

## Component Status Matrix

| Component | Status | Primary Tools / Libraries | Notes |
| --- | --- | --- | --- |
| Traffic corpus (controlled source datasets) | **Acquired & Verified** | PCAP/PCAPNG + DGA CSV | 5 captures validated via `inventory.validate_pcap` + 10,000-row DGA CSV verified; see `docs/TRAFFIC_CORPUS.md` & `data/manifests/corpus_sources.yaml`. Labelled CIC-IDS2017 flow CSV not yet acquired. |
| PCAP inventory & validation | **Implemented** | Python, `capinfos`, `tshark`, `hashlib` | Implemented in `src/pcap/inventory.py` (commit `f569a7c`); `tests/test_pcap_inventory.py` reported 16 passed in `TASK-002`. |
| Offline PCAP builder & JSON manifest | **Implemented** | Python, `editcap`, `mergecap`, `inventory.validate_pcap` | Implemented in `src/pcap/builder.py` (commit `907d83f`); `tests/test_pcap_builder.py` reported 14 passed in final `TASK-003` run. Complete test suite not yet rerun together. |
| Offline traffic extraction — **Zeek** | **Tool Validated; Wrapper Planned** | Zeek `8.0.12` (`/opt/zeek/bin/zeek`, offline `-r` JSON) | Validated offline on CTU Botnet 42 (see `ENVIRONMENT.md` / `TASK_HISTORY.md`). Pipeline must consume only `conn.log` and `dns.log` (ignore TLS and other logs). |
| Offline traffic extraction — **CICFlowMeter** | **Tool Validated; Wrapper Planned** | `cicflowmeter==0.5.0` (`.venv`, offline `-f` with `TZ=UTC`) | Validated offline on CTU Normal DNS and CTU Botnet 42. Requires `TZ=UTC`; currently uses a local `.venv` `sniffer.py` patch and is not yet in `requirements.txt`. |
| Event normalisation | **Planned** | Python, Pandas | Align Zeek conn/DNS events and CICFlowMeter flows while keeping manifests/labels separate. |
| Feature engineering | **Planned** | Pandas, NumPy | Ground-truth labels from scenario manifests must **never** enter model feature matrices. |
| Detection modules (DDoS, Beaconing, DGA, Port Scanning) | **Planned** | Python, Scikit-learn, Joblib | Only the 4 approved modules; ML models committed only when training features match inference features. |
| Alert engine | **Planned** | Python | Converts detection scores/flags into structured alert records. |
| Event replay | **Planned** | Python | Replays extracted **events** offline (no `tcpreplay`); uses **relative timestamps** for CTU-Normal-20. |
| Persistent alert storage | **Planned** | SQLite (`sqlite3`, Python stdlib) | No external DB server required. |
| Dashboard | **Planned** | Streamlit, Plotly | Shows only the 4 approved detection modules. |
| DNS Tunnelling / Encrypted-session malware / Data Exfiltration | **Excluded** | — | Explicitly out of scope; do not implement placeholders. |

## Dataset and Ground-Truth Separation

Per `AGENTS.md` Section 7:
- Original source PCAPs (`data/raw/`) must be preserved unchanged.
- Processed artifacts (`data/processed/`) must remain separate from raw source captures.
- Scenario manifests hold expected labels/categories (`scenario_name`, `expected_category`) strictly for evaluation and traceability — **never** as ML input features.
- Large PCAPs and trained model binaries stay out of Git (`.gitignore` already covers `data/raw/`, `data/processed/`, `data/sample_pcaps/`, `models/*.joblib`, `logs/`).

## Implemented Module Overview (`src/pcap/`)

### `src/pcap/inventory.py`
- `SUPPORTED_EXTENSIONS`: `frozenset({".pcap", ".pcapng"})`
- `DEFAULT_TIMEOUT_SECONDS`: `30.0`
- `PcapValidationResult` (frozen dataclass with `to_dict()`): path, validity flag, error tuple, format, byte size, packet count, UTC ISO-8601 start/end times, duration in seconds, SHA-256 hex digest, `capinfos_ok`, `tshark_ok`.
- `compute_sha256(file_path, chunk_size=65536) -> str`: streaming read-only SHA-256 calculation.
- `validate_pcap(file_path, *, timeout_seconds=30.0, capinfos_bin="capinfos", tshark_bin="tshark") -> PcapValidationResult`: validates existence, regular-file type, readability, non-zero size, computes SHA-256, runs `capinfos -M -t -s -c -a -e -u -S -C`, and verifies full-file readability via `tshark -r <file> -n -q`.
- `inventory_directory(directory, *, timeout_seconds=30.0, capinfos_bin="capinfos", tshark_bin="tshark") -> list[PcapValidationResult]`: recursively finds `.pcap`/`.pcapng` files (case-insensitive), sorts deterministically, and validates each entry.

### `src/pcap/builder.py`
- `PcapBuildError(RuntimeError)`: raised on source validation failure, zero-packet source, CLI error/timeout/missing executable, failed post-merge verification, or commit error.
- Frozen dataclasses: `SourceCapture`, `SourceManifestEntry`, `BuildManifest`, `PcapBuildResult`.
- `build_pcap(sources, output_path, *, manifest_path=None, overwrite=False, timeout_seconds=30.0, editcap_bin="editcap", mergecap_bin="mergecap", capinfos_bin="capinfos", tshark_bin="tshark", project_root=None) -> PcapBuildResult`:
  - Rejects non-`.pcapng` output extensions, duplicate resolved source paths, source/output/manifest collisions, and existing outputs/manifests unless `overwrite=True`.
  - Validates all sources and verifies the merged `.pcapng` output (format and `packet_count > 0`) by reusing `inventory.validate_pcap`.
  - Applies relative timestamp offsets (positive or negative) via `editcap -t <offset> -F pcapng` only when non-zero; merges via `mergecap -F pcapng -w <staged>`.
  - Uses same-filesystem temporary staging directories cleaned up automatically, plus backup/rollback on overwrite failure.
  - Emits a portable JSON manifest using project-relative POSIX paths inside `project_root` and bare filenames outside `project_root`.
- `write_manifest(manifest, manifest_path, *, overwrite=False) -> Path`: stages and writes a JSON build manifest with overwrite protection and rollback safety.

### Subprocess & Filesystem Conventions
- Always use `pathlib.Path` for filesystem paths.
- Always invoke external CLI tools via `subprocess.run(..., shell=False, capture_output=True, text=True, check=False, timeout=timeout_seconds)`.
- Never modify source capture files in place.
