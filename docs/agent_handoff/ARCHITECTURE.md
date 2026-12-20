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
Traffic Corpus / Controlled Source PCAPs (data/raw/, Git-ignored)  ◄── PENDING
        │
        ▼
[PCAP Inventory & Validation]  ◄── IMPLEMENTED (src/pcap/inventory.py)
        │
        ▼
[Offline PCAP Builder + JSON Manifest]  ◄── IMPLEMENTED (src/pcap/builder.py)
        │  (Editcap timestamp offsets + Mergecap -> PCAPNG + separate manifest)
        ▼
[Offline Traffic Extraction]  ◄── PLANNED
   ├── Zeek (protocol & conn logs)
   └── CICFlowMeter (bidirectional flow CSVs)
        │
        ▼
[Event Normalisation]  ◄── PLANNED
        │
        ▼
[Feature Engineering (Pandas / NumPy)]  ◄── PLANNED (no ground-truth labels as features!)
        │
        ▼
[ML Detection Modules (Scikit-learn / Joblib)]  ◄── PLANNED
        │
        ▼
[Alert Engine]  ◄── PLANNED
        │
        ▼
[Offline Event Replay]  ◄── PLANNED (structured events, NOT raw packets)
        │
        ▼
[SQLite Alert Store]  ◄── PLANNED (stdlib sqlite3)
        │
        ▼
[Streamlit + Plotly Dashboard]  ◄── PLANNED
```

## Component Status Matrix

| Component | Status | Primary Tools / Libraries | Notes |
| --- | --- | --- | --- |
| Traffic corpus (controlled source PCAPs: synthetic/labelled public datasets) | **Pending** | Scapy (`wrpcap`/`wrpcapng`), labelled public datasets | Only synthetic test fixtures inside `tests/` exist today; no real traffic corpus or `data/` directories exist yet. |
| PCAP inventory & validation | **Implemented** | Python, `capinfos`, `tshark`, `hashlib` | Implemented in `src/pcap/inventory.py` (commit `f569a7c`); `tests/test_pcap_inventory.py` reported 16 passed in `TASK-002`. |
| Offline PCAP builder & JSON manifest | **Implemented** | Python, `editcap`, `mergecap`, `inventory.validate_pcap` | Implemented in `src/pcap/builder.py` (commit `907d83f`); `tests/test_pcap_builder.py` reported 14 passed in final `TASK-003` run. Complete test suite not yet rerun together. |
| Offline traffic extraction — **Zeek** | **Planned** | Zeek CLI (offline `-r` mode) | Zeek is not yet installed/found on `PATH`. |
| Offline traffic extraction — **CICFlowMeter** | **Planned** | CICFlowMeter CLI / Python or Java tool | CICFlowMeter is not yet installed/found on `PATH`; implementation variant not yet chosen. |
| Event normalisation | **Planned** | Python, Pandas | Will align Zeek logs and CICFlowMeter flows into a consistent event schema while keeping manifests/labels separate. |
| Feature engineering | **Planned** | Pandas, NumPy | Ground-truth labels from scenario manifests must **never** enter model feature matrices. |
| ML detection modules | **Planned** | Scikit-learn, Joblib | Classical ML models; trained `.joblib` binaries stay out of Git (`models/*.joblib` is in `.gitignore`). |
| Alert engine | **Planned** | Python | Converts detection scores/flags into structured alert records. |
| Event replay | **Planned** | Python | Replays normalized/extracted **events** offline to simulate temporal detection flow without packet retransmission (`tcpreplay` is prohibited). |
| Persistent alert storage | **Planned** | SQLite (`sqlite3`, Python stdlib) | No external DB server required. |
| Dashboard | **Planned** | Streamlit, Plotly | Interactive visualization of detections and alerts. |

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
