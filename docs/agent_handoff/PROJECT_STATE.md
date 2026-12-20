# Project State

**Last updated:** `2026-12-20` (recorded after commit `e81daa5` to document completed offline Zeek and CICFlowMeter tool validations; working tree holds uncommitted handoff doc updates awaiting review).

## Project Objective

Build a **strictly passive, AI-powered Network Threat Detection System** in Python that analyzes controlled PCAP/PCAPNG files containing benign and simulated malicious traffic, extracts network metadata and bidirectional flows, detects suspicious behavior using classical machine learning, stores structured alerts in SQLite, and presents detections via a Streamlit and Plotly dashboard.

The system must never capture live traffic, open sockets, inject/replay packets onto networks, attack, probe, scan, or decrypt payloads.

## Final Approved Detection Scope

- **In scope (exactly four detection modules):**
  1. **DDoS Detection**
  2. **Botnet C2 Beaconing Detection**
  3. **DGA Domain Detection**
  4. **Port Scanning Detection**
- **Explicitly excluded (out of scope — do not implement placeholders, models, or dashboard entries):**
  1. **DNS Tunnelling**
  2. **Malware Inside Encrypted Sessions**
  3. **Data Exfiltration**
- **Deferred dataset:** `CIC-Bell-DNS-EXF-2021` (do not download or use).

## Current Development Stage

- **Completed stage:** PCAP Management Foundation (`src/pcap/inventory.py` and `src/pcap/builder.py`) and initial **Traffic Corpus Acquisition & Verification** (5 PCAP/PCAPNG captures validated via `inventory.validate_pcap` + 1 verified DGA Domains CSV; see [`docs/TRAFFIC_CORPUS.md`](../TRAFFIC_CORPUS.md) and [`data/manifests/corpus_sources.yaml`](../../data/manifests/corpus_sources.yaml)).
- **Next development stage (`AGENTS.md` Section 10):** **Offline Network Traffic Extraction**:
  1. Zeek (`8.0.12`, `/opt/zeek/bin/zeek`) installation & offline validation — **Completed** (pipeline must consume only `conn.log` and `dns.log`).
  2. CICFlowMeter (`0.5.0`, `.venv`, offline `-f` with `TZ=UTC`) installation & offline validation — **Completed** (local `sniffer.py` patch active with `.bak` backup).
  3. Offline extraction modules, integration wrapper design, and runtime feature schema verification — **Pending (not implemented yet)**.
- Stage 1 objectives summary:
  1. PCAP inventory and validation — **Completed** (`src/pcap/inventory.py`, commit `f569a7c`)
  2. Offline PCAP construction and merging (PCAP Builder) — **Completed / IMPLEMENTED** (`src/pcap/builder.py`, commit `907d83f`)
  3. Scenario manifest generation — **Implemented (JSON build manifest in `src/pcap/builder.py`)**; corpus catalog manifest created at `data/manifests/corpus_sources.yaml`
  4. PCAP integrity verification — **Implemented** (SHA-256 + `capinfos`/`tshark` verification in `inventory.py`, verified against all 5 acquired real captures and reused by `builder.py`)

## Task Status Breakdown

### Completed Tasks
1. **Repository initialization & baseline environment setup** (prior to accessible agent conversation; verified via Git log and inspection):
   - Created `README.md`, `.gitignore`, `requirements.txt`, and isolated Python `3.13.5` `.venv`.
   - Added and committed `AGENTS.md` (commit `88d1819`).
2. **Task 1 — Read-Only Environment & Project Inspection** (`2026-12-20`):
   - Verified directory structure, Git status, `.venv`, Python `3.13.5`, installed packages, `pip check`, and Wireshark CLI tools (`tshark`, `mergecap`, `editcap`, `capinfos` `4.4.19`).
   - Confirmed `zeek` and `cicflowmeter` were not found on `PATH`.
   - Confirmed no React, TypeScript, or Node.js files exist.
3. **Task 2 — PCAP Inventory and Validation** (`2026-12-20`, committed in `f569a7c`):
   - Created `src/pcap/__init__.py`, `src/pcap/inventory.py`, and `tests/test_pcap_inventory.py`.
   - Executed `.venv/bin/python -m pytest -v tests/test_pcap_inventory.py`: **16 passed, 0 failed** in `3.25s`.
4. **Task 4 — Persistent Agent Handoff Documentation** (`2026-12-20`, committed in `8839bac`):
   - Created 10 documentation files under `docs/agent_handoff/`.
5. **TASK-003 — Offline PCAP Builder** (`2026-12-20`, Status: **IMPLEMENTED**, committed in `907d83f`):
   - Created `src/pcap/builder.py` and `tests/test_pcap_builder.py` without modifying `src/pcap/inventory.py` or `src/pcap/__init__.py`.
   - Implemented: source capture validation (reusing `inventory.validate_pcap`), timestamp adjustment using Editcap (positive and negative offsets, only when non-zero), PCAPNG merging using Mergecap, ground-truth JSON manifest generation, SHA-256 integrity checks, transactional overwrite protection with backup/rollback, same-filesystem temporary staging and cleanup, portable manifest paths (project-relative inside repo, bare filename outside), and `.pcapng` output extension & format validation.
   - Initial Builder test run: **11 passed, 3 failed** in `10.32s` (3 test-assertion mismatches only; no changes to `builder.py`).
   - Final Builder test run: **14 passed, 0 failed** in `7.56s`.
6. **Task 5 — Handoff Documentation Update (Post `TASK-003`)** (`2026-12-20`, committed in `1c5a53e` and `62305da`):
   - Updated handoff docs to reflect `TASK-003` completion and `ARCHITECTURE.md` status.
7. **Task 6 — CTU-Normal-20 Timestamp Anomaly Record** (`2026-12-20`, uncommitted):
   - Recorded `ANOMALOUS_EPOCH_TIMESTAMPS` (`1970-01-01`) for `data/raw/ctu_normal_https/2017-04-30_win-normal.pcap` in `KNOWN_ISSUES.md` (subsequently also recorded in `TRAFFIC_CORPUS.md` and `corpus_sources.yaml`). Original PCAP preserved unchanged; relative timestamps required for future replay.
8. **Task 7 — Dataset Artifact Security Audit** (`2026-12-20`, uncommitted):
   - Created `docs/security/DATASET_ARTIFACT_AUDIT.md` (static read-only audit of all 10 files under `data/raw/`; 0 executables, 0 archives, ClamAV unavailable). Original snapshot preserved with a dated post-download addendum for `CIC-IDS2017 Friday`.
9. **Task 8 / Task 9 — Finalize Detection Scope & Traffic Corpus Verification** (`2026-12-20`, committed in `e81daa5`):
   - Locked in the 4 approved detection modules and 3 explicitly excluded categories (`AGENTS.md`, `ARCHITECTURE.md`, `TECHNICAL_DECISIONS.md`).
   - Verified all 5 acquired PCAP/PCAPNG captures with `inventory.validate_pcap` — including `data/raw/cic_ids2017/Friday-WorkingHours.pcapng` (`8,839,309,056` bytes, SHA-256 exact match, `9,997,874` packets, `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`).
   - Verified `data/raw/dga_reference/dga_domains_sample.csv` (`294,998` bytes, `10,000` lines, `5,019 legit`, `4,981 dga`, `26` label-source pairs).
   - Created `docs/TRAFFIC_CORPUS.md` and `data/manifests/corpus_sources.yaml`, and completed `DATASET_ARTIFACT_AUDIT.md` addendum.
10. **Extraction Tool Validations — Zeek & CICFlowMeter** (`2026-12-20`, details in [`TASK_HISTORY.md`](TASK_HISTORY.md) and [`ENVIRONMENT.md`](ENVIRONMENT.md)):
    - **Zeek `8.0.12`** validated offline on CTU Botnet 42 (`19s`, zero extraction/JSON errors, `31,736` `conn.log` and `59,381` `dns.log` records).
    - **CICFlowMeter `0.5.0`** validated offline (`-f`, `TZ=UTC`) on CTU Normal DNS (`1,787` flows, `82` features) and CTU Botnet 42 (`20,189` flows, `82` features).

### In-Progress Tasks
- **Handoff documentation update:** Recording Zeek and CICFlowMeter validation results (awaiting user review before committing).

### Pending Tasks (Not Started)
- Optionally export `builder.py` symbols from `src/pcap/__init__.py` (only if explicitly approved).
- **Offline Network Traffic Extraction implementation:**
  - Design and build offline Zeek wrapper (consuming only `conn.log` and `dns.log`) and CICFlowMeter wrapper (enforcing `-f` and `TZ=UTC`, plus deciding a reproducible integration approach for the local `sniffer.py` patch).
  - Reconcile `requirements.txt` with installed `cicflowmeter==0.5.0` (and its dependencies) when approved.
  - Run extraction and inspect runtime feature schemas on the remaining acquired captures (including `CIC-IDS2017 Friday` and `CTU-Normal-20`).
- Event normalization and feature engineering (Pandas, NumPy).
- Detection modules (strictly the 4 approved modules: DDoS, Botnet C2 Beaconing, DGA Domain, Port Scanning) and ML model persistence (Joblib) where training features match runtime features.
- Alert engine and SQLite alert storage.
- Offline event replay mechanism (replaying structured events, not raw packets; relative timestamps for `CTU-Normal-20`).
- Streamlit + Plotly dashboard (only the 4 approved detection modules).
- Optional acquisition of a compatible labelled **CIC-IDS2017 Friday** flow CSV dataset (only if explicitly approved).

## Existing Source Files

- [`src/pcap/__init__.py`](../../src/pcap/__init__.py) (19 lines) — exports `DEFAULT_TIMEOUT_SECONDS`, `SUPPORTED_EXTENSIONS`, `PcapValidationResult`, `compute_sha256`, `inventory_directory`, `validate_pcap`.
- [`src/pcap/inventory.py`](../../src/pcap/inventory.py) (429 lines) — offline read-only PCAP/PCAPNG validation (`validate_pcap`), SHA-256 hashing (`compute_sha256`), `capinfos` metadata extraction, `tshark` read verification, and recursive directory inventory (`inventory_directory`).
- [`src/pcap/builder.py`](../../src/pcap/builder.py) — offline PCAP/PCAPNG builder (`build_pcap`, `write_manifest`, `SourceCapture`, `SourceManifestEntry`, `BuildManifest`, `PcapBuildResult`, `PcapBuildError`) reusing `inventory.validate_pcap` with Editcap offsets, Mergecap PCAPNG merging, transactional overwrite rollback, same-filesystem staging, portable manifest paths, and `.pcapng` format validation.

*(No `src/__init__.py` exists; Python 3.13 implicit namespace package resolution is used. `src/pcap/__init__.py` was intentionally not modified during `TASK-003`.)*

## Existing Test Files

- [`tests/test_pcap_inventory.py`](../../tests/test_pcap_inventory.py) (328 lines) — 16 pytest tests using Scapy offline `wrpcap()` / `wrpcapng()`, temporary directories, and monkeypatched subprocess failure scenarios.
- [`tests/test_pcap_builder.py`](../../tests/test_pcap_builder.py) — 14 pytest tests covering real `editcap`/`mergecap`/`capinfos`/`tshark` integration, manifest portability, transactional rollback, overwrite protection, collision rejection, `.pcapng` validation, and mocked subprocess error/timeout cleanup.

## Other Repository Files

- [`AGENTS.md`](../../AGENTS.md) (162 lines) — project instructions, final 4-module scope, exclusions, safety rules, and Stage 2 status.
- [`README.md`](../../README.md) (1 line) — placeholder title (`# network-threat-detection`).
- [`requirements.txt`](../../requirements.txt) (11 lines) — pinned Python packages matching `.venv`.
- [`.gitignore`](../../.gitignore) (10 lines) — ignores `.venv/`, `__pycache__/`, `*.pyc`, `.env`, `data/raw/`, `data/processed/`, `data/sample_pcaps/`, `models/*.joblib`, `logs/`, `.pytest_cache/`.
- [`docs/TRAFFIC_CORPUS.md`](../TRAFFIC_CORPUS.md) — verified corpus catalog and detection-module mapping.
- [`docs/security/DATASET_ARTIFACT_AUDIT.md`](../security/DATASET_ARTIFACT_AUDIT.md) — static read-only security audit snapshot + dated post-download addendum for `CIC-IDS2017 Friday`.
- [`data/manifests/corpus_sources.yaml`](../../data/manifests/corpus_sources.yaml) — machine-readable corpus manifest (tracked; not ignored by `.gitignore`).

## Traffic Corpus Status Summary

| Dataset | Artifact | Status |
| --- | --- | --- |
| **CIC-IDS2017 Friday** | `data/raw/cic_ids2017/Friday-WorkingHours.pcapng` | **Acquired & Verified** (`8,839,309,056` bytes, `9,997,874` pkts, PCAPNG, SHA-256 exact match, `is_valid=True`) |
| **CTU-13 Scenario 42** | `data/raw/ctu_botnet42/botnet-capture-20110810-neris.pcap` | **Acquired & Verified** (`58,266,506` bytes, `323,154` pkts, PCAP, `is_valid=True`) |
| **CTU Mixed Capture 1** | `data/raw/ctu_mixed_adware/2015-07-28_mixed.pcap` | **Acquired & Verified** (`893,718,425` bytes, `1,437,980` pkts, PCAP, `is_valid=True`) |
| **CTU Normal DNS** | `data/raw/ctu_normal_dns/2015-03-24_capture1-only-dns.pcap` | **Acquired & Verified** (`772,961` bytes, `5,966` pkts, PCAP, `is_valid=True`) |
| **CTU-Normal-20 HTTPS** | `data/raw/ctu_normal_https/2017-04-30_win-normal.pcap` | **Acquired & Verified** (`282,415,864` bytes, `402,724` pkts, PCAP, `ANOMALOUS_EPOCH_TIMESTAMPS` preserved) |
| **DGA Domains Sample CSV** | `data/raw/dga_reference/dga_domains_sample.csv` | **Acquired & Verified** (`294,998` bytes, `10,000` lines; CSV, not a PCAP) |
| **CIC-IDS2017 Friday labelled flow CSV** | — | **Not Yet Acquired** (pending; do not download without approval) |
| **CIC-Bell-DNS-EXF-2021** | `data/raw/cic_bell_dns/` (empty) | **Deferred** (do not download or use) |

*(Directories `data/raw/`, `data/processed/` (empty), and `data/sample_pcaps/` (empty) exist and are Git-ignored. `models/` and `logs/` do not exist yet.)*

## Current Git State

- **Branch:** `main` tracking `origin/main`
- **HEAD commit:** `e81daa5` (`Finalize detection architecture and traffic corpus`)
- **Working tree:** Uncommitted handoff doc updates recording Zeek & CICFlowMeter validations (awaiting user review before commit):
  - Modified: `docs/agent_handoff/ENVIRONMENT.md`, `docs/agent_handoff/PROJECT_STATE.md`, `docs/agent_handoff/KNOWN_ISSUES.md`, `docs/agent_handoff/TASK_HISTORY.md`, `docs/agent_handoff/TECHNICAL_DECISIONS.md`

Recent commits (oldest to newest):

| Commit | Date | Message | Files |
| --- | --- | --- | --- |
| `09f3958` | `2026-12-19 17:21:03 +0530` | `Initial commit` | `README.md` |
| `0ecc723` | `2026-12-19 23:10:55 +0530` | `initial project setup` | `.gitignore`, `requirements.txt` |
| `07cf6be` | `2026-12-19 23:33:39 +0530` | `Merge branch 'main' of https://github.com/Noelmass/network-threat-detection` | Merge commit |
| `88d1819` | `2026-12-20 08:51:03 +0530` | `AGENTS.MD` | `AGENTS.md` |
| `f569a7c` | `2026-12-20 08:58:18 +0530` | `Add PCAP inventory and validation` | `src/pcap/__init__.py`, `src/pcap/inventory.py`, `tests/test_pcap_inventory.py` |
| `8839bac` | `2026-12-20` | `Add persistent AI agent handoff documentation` | `docs/agent_handoff/` (10 files) |
| `907d83f` | `2026-12-20` | `Implement offline PCAP builder` | `src/pcap/builder.py`, `tests/test_pcap_builder.py` |
| `1c5a53e` | `2026-12-20` | `Update project handoff after PCAP builder` | Handoff docs |
| `62305da` | `2026-12-20` | `Update project handoff after PCAP builder` | `docs/agent_handoff/ARCHITECTURE.md` |
| `e81daa5` | `2026-12-20` | `Finalize detection architecture and traffic corpus` | `AGENTS.md`, `data/manifests/corpus_sources.yaml`, `docs/TRAFFIC_CORPUS.md`, `docs/security/DATASET_ARTIFACT_AUDIT.md`, handoff docs |

## Current Environment Status

- **Python `.venv`:** Present and isolated (`include-system-site-packages = false`), Python `3.13.5`.
- **Wireshark CLI tools:** `tshark`, `mergecap`, `editcap`, and `capinfos` (`4.4.19`) available on `PATH`.
- **Offline extraction tools (installed & validated):** **Zeek `8.0.12`** (`/opt/zeek/bin/zeek`) and **`cicflowmeter==0.5.0`** (`.venv`, offline `-f` with `TZ=UTC` and local `sniffer.py` patch). See [`ENVIRONMENT.md`](ENVIRONMENT.md) for details and caveats.
- **Missing future Python packages:** `scikit-learn`, `joblib`, `streamlit`, `plotly` are not installed yet.

See [`ENVIRONMENT.md`](ENVIRONMENT.md) for complete versions and details.

## Last Known Successful Tests

- **Inventory tests (`TASK-002`, `2026-12-20`):**
  - Command: `.venv/bin/python -m pytest -v tests/test_pcap_inventory.py`
  - Result: `16 passed in 3.25s` (0 failed, 0 skipped)
- **Builder tests (`TASK-003`, `2026-12-20`):**
  - Initial run: `.venv/bin/python -m pytest -v tests/test_pcap_builder.py` → `11 passed, 3 failed in 10.32s` (all 3 failures were test-assertion issues; fixed in `tests/test_pcap_builder.py`)
  - Final run: `.venv/bin/python -m pytest -v tests/test_pcap_builder.py` → `14 passed, 0 failed in 7.56s`
- **Complete test suite (`TASK-012`, `2026-12-20`):**
  - Command: `.venv/bin/python -m pytest -v`
  - Result: **`30 passed in 10.72s`** (0 failed, 0 skipped — `tests/test_pcap_builder.py`: 14, `tests/test_pcap_inventory.py`: 16)
- **Scope caveat:** Automated pytest suites run against synthetic offline captures generated via Scapy's `wrpcap()` / `wrpcapng()` inside temporary directories. Additionally, `src.pcap.inventory.validate_pcap` has been executed directly against all **5 acquired real PCAP/PCAPNG captures** (all `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`); `src/pcap/builder.py` has not yet been run against real captures.
- **Note for next agent:** Re-run `.venv/bin/python -m pytest -v` after future code changes (see [`NEXT_AGENT_START_HERE.md`](NEXT_AGENT_START_HERE.md)).
