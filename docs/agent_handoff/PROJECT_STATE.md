# Project State

**Last updated:** `2026-12-20` (recorded after `TASK-003` implementation commit `907d83f` during handoff doc update; working tree will show the 6 updated `docs/agent_handoff/` files uncommitted until reviewed).

## Project Objective

Build a **strictly passive, AI-powered Network Threat Detection System** in Python that analyzes controlled PCAP/PCAPNG files containing benign and simulated malicious traffic, extracts network metadata and bidirectional flows, detects suspicious behavior using classical machine learning, stores structured alerts in SQLite, and presents detections via a Streamlit and Plotly dashboard.

The system must never capture live traffic, open sockets, inject/replay packets onto networks, attack, probe, scan, or decrypt payloads.

## Current Development Stage

- **Active stage (`AGENTS.md` Section 10):** PCAP Management Foundation (Stage 1).
- Immediate stage objectives:
  1. PCAP inventory and validation — **Completed** (`src/pcap/inventory.py`, commit `f569a7c`)
  2. Offline PCAP construction and merging (PCAP Builder) — **Completed / IMPLEMENTED** (`src/pcap/builder.py`, commit `907d83f`)
  3. Scenario manifest generation — **Implemented (JSON build manifest in `src/pcap/builder.py`)**; broader scenario dataset workflows remain pending
  4. PCAP integrity verification — **Implemented** (SHA-256 hashing + `capinfos`/`tshark` verification in `inventory.py`, reused pre- and post-merge by `builder.py`)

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
   - **Important:** The **complete test suite** (including `tests/test_pcap_inventory.py` alongside `tests/test_pcap_builder.py`) has **not yet been rerun** after `TASK-003`.

### In-Progress Tasks
- **Handoff Documentation Update (`docs/agent_handoff/`):** Updated 6 living documents to record `TASK-003` completion; awaiting user review before committing.

### Pending Tasks (Not Started)
- Rerun the **complete test suite** (`.venv/bin/python -m pytest -v`) to verify `tests/test_pcap_inventory.py` and `tests/test_pcap_builder.py` together.
- Optionally export `builder.py` symbols from `src/pcap/__init__.py` (only if explicitly approved).
- Install and configure **Zeek** and **CICFlowMeter**.
- Build offline PCAP extraction pipelines (Zeek log parsing, CICFlowMeter flow extraction).
- Event normalization and feature engineering (Pandas, NumPy).
- Classical ML detection models (Scikit-learn) and model persistence (Joblib).
- Alert engine and SQLite alert storage.
- Offline event replay mechanism (replaying structured events, not raw packets).
- Streamlit + Plotly dashboard.
- Assemble controlled benign and simulated/labelled public PCAP datasets in ignored `data/` directories.

## Existing Source Files

- [`src/pcap/__init__.py`](../../src/pcap/__init__.py) (19 lines) — exports `DEFAULT_TIMEOUT_SECONDS`, `SUPPORTED_EXTENSIONS`, `PcapValidationResult`, `compute_sha256`, `inventory_directory`, `validate_pcap`.
- [`src/pcap/inventory.py`](../../src/pcap/inventory.py) (429 lines) — offline read-only PCAP/PCAPNG validation (`validate_pcap`), SHA-256 hashing (`compute_sha256`), `capinfos` metadata extraction, `tshark` read verification, and recursive directory inventory (`inventory_directory`).
- [`src/pcap/builder.py`](../../src/pcap/builder.py) — offline PCAP/PCAPNG builder (`build_pcap`, `write_manifest`, `SourceCapture`, `SourceManifestEntry`, `BuildManifest`, `PcapBuildResult`, `PcapBuildError`) reusing `inventory.validate_pcap` with Editcap offsets, Mergecap PCAPNG merging, transactional overwrite rollback, same-filesystem staging, portable manifest paths, and `.pcapng` format validation.

*(No `src/__init__.py` exists; Python 3.13 implicit namespace package resolution is used. `src/pcap/__init__.py` was intentionally not modified during `TASK-003`.)*

## Existing Test Files

- [`tests/test_pcap_inventory.py`](../../tests/test_pcap_inventory.py) (328 lines) — 16 pytest tests using Scapy offline `wrpcap()` / `wrpcapng()`, temporary directories, and monkeypatched subprocess failure scenarios.
- [`tests/test_pcap_builder.py`](../../tests/test_pcap_builder.py) — 14 pytest tests covering real `editcap`/`mergecap`/`capinfos`/`tshark` integration, manifest portability, transactional rollback, overwrite protection, collision rejection, `.pcapng` validation, and mocked subprocess error/timeout cleanup.

## Other Repository Files

- [`AGENTS.md`](../../AGENTS.md) (142 lines) — project instructions and strict boundaries.
- [`README.md`](../../README.md) (1 line) — placeholder title (`# network-threat-detection`).
- [`requirements.txt`](../../requirements.txt) (11 lines) — pinned Python packages matching `.venv`.
- [`.gitignore`](../../.gitignore) (10 lines) — ignores `.venv/`, `__pycache__/`, `*.pyc`, `.env`, `data/raw/`, `data/processed/`, `data/sample_pcaps/`, `models/*.joblib`, `logs/`, `.pytest_cache/`.

*(Directories `data/`, `models/`, and `logs/` do not exist yet.)*

## Current Git State

- **Branch:** `main` tracking `origin/main`
- **HEAD commit (before this handoff doc update):** `907d83f` (`Implement offline PCAP builder`)
- **Working tree before this doc update:** clean (`## main...origin/main`)
- **Working tree after this doc update:** modified 6 files under `docs/agent_handoff/` (awaiting user review before commit)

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

## Current Environment Status

- **Python `.venv`:** Present and isolated (`include-system-site-packages = false`), Python `3.13.5`.
- **Dependency check:** `pip check` reported `No broken requirements found.`
- **Wireshark CLI tools:** `tshark`, `mergecap`, `editcap`, and `capinfos` (`4.4.19`) available on `PATH`.
- **Missing CLI tools:** `zeek` and `cicflowmeter` were not found on `PATH` during inspection (`/opt` was inaccessible in the sandbox view).
- **Missing future Python packages:** `scikit-learn`, `joblib`, `streamlit`, `plotly` are not installed yet (not needed for Stage 1).

See [`ENVIRONMENT.md`](ENVIRONMENT.md) for complete versions and details.

## Last Known Successful Tests

- **Inventory tests (`TASK-002`, `2026-12-20`):**
  - Command: `.venv/bin/python -m pytest -v tests/test_pcap_inventory.py`
  - Result: `16 passed in 3.25s` (0 failed, 0 skipped)
- **Builder tests (`TASK-003`, `2026-12-20`):**
  - Initial run: `.venv/bin/python -m pytest -v tests/test_pcap_builder.py` → `11 passed, 3 failed in 10.32s` (all 3 failures were test-assertion issues; fixed in `tests/test_pcap_builder.py`)
  - Final run: `.venv/bin/python -m pytest -v tests/test_pcap_builder.py` → `14 passed, 0 failed in 7.56s`
- **Complete test suite status:** The **complete test suite** (running `tests/test_pcap_inventory.py` and `tests/test_pcap_builder.py` together) has **not yet been rerun** after `TASK-003`.
- **Scope caveat:** Tests ran only against synthetic offline captures generated via Scapy's `wrpcap()` / `wrpcapng()` inside temporary directories; no real sample PCAP files existed in the repository.
- **Note for next agent:** Treat these as previously reported results and re-run the complete pytest suite when resuming (see [`NEXT_AGENT_START_HERE.md`](NEXT_AGENT_START_HERE.md)).
