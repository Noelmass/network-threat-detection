# Project State

**Last updated:** `2026-12-20` (recorded during Task 4: persistent handoff documentation creation, at commit `f569a7c2eef1e0a42466a1907f4073065f465310` before committing `docs/agent_handoff/`).

## Project Objective

Build a **strictly passive, AI-powered Network Threat Detection System** in Python that analyzes controlled PCAP/PCAPNG files containing benign and simulated malicious traffic, extracts network metadata and bidirectional flows, detects suspicious behavior using classical machine learning, stores structured alerts in SQLite, and presents detections via a Streamlit and Plotly dashboard.

The system must never capture live traffic, open sockets, inject/replay packets onto networks, attack, probe, scan, or decrypt payloads.

## Current Development Stage

- **Active stage (`AGENTS.md` Section 10):** PCAP Management Foundation (Stage 1).
- Immediate stage objectives:
  1. PCAP inventory and validation — **Completed**
  2. Offline PCAP construction and merging (PCAP Builder) — **In Progress (design proposed; awaiting user approval before writing code)**
  3. Scenario manifest generation — **Pending** (initial JSON manifest is part of the proposed PCAP Builder scope)
  4. PCAP integrity verification — **Partially implemented** (SHA-256 hashing and `capinfos`/`tshark` verification exist in `inventory.py`; builder output verification is pending)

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

### In-Progress Tasks (Awaiting Approval / Not Yet Implemented)
- **Task 3 — Offline PCAP Builder (`src/pcap/builder.py`, `tests/test_pcap_builder.py`)**:
  - Proposed interfaces, data structures, error mapping, and test plan were delivered to the user on `2026-12-20`.
  - **No files have been created or modified** for the builder yet; awaiting explicit user approval of the proposed interfaces.
- **Task 4 — Persistent Agent Handoff Documentation (`docs/agent_handoff/`)**:
  - Documentation files created during this task; awaiting user review before committing to Git.

### Pending Tasks (Not Started)
- Implement and test `src/pcap/builder.py` and `tests/test_pcap_builder.py` (once approved).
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

*(No `src/__init__.py` exists; Python 3.13 implicit namespace package resolution is used.)*

## Existing Test Files

- [`tests/test_pcap_inventory.py`](../../tests/test_pcap_inventory.py) (328 lines) — 16 pytest tests using Scapy offline `wrpcap()` / `wrpcapng()`, temporary directories, and monkeypatched subprocess failure scenarios.

## Other Repository Files

- [`AGENTS.md`](../../AGENTS.md) (142 lines) — project instructions and strict boundaries.
- [`README.md`](../../README.md) (1 line) — placeholder title (`# network-threat-detection`).
- [`requirements.txt`](../../requirements.txt) (11 lines) — pinned Python packages matching `.venv`.
- [`.gitignore`](../../.gitignore) (10 lines) — ignores `.venv/`, `__pycache__/`, `*.pyc`, `.env`, `data/raw/`, `data/processed/`, `data/sample_pcaps/`, `models/*.joblib`, `logs/`, `.pytest_cache/`.

*(Directories `data/`, `models/`, and `logs/` do not exist yet.)*

## Current Git State

- **Branch:** `main` tracking `origin/main`
- **HEAD commit (before creating `docs/agent_handoff/`):** `f569a7c2eef1e0a42466a1907f4073065f465310` (`Add PCAP inventory and validation`)
- **Working tree before Task 4:** clean (`## main...origin/main`)
- **Working tree after Task 4:** untracked `docs/agent_handoff/` directory (awaiting user review before commit)

Recent commits (oldest to newest):

| Commit | Date | Message | Files |
| --- | --- | --- | --- |
| `09f3958` | `2026-12-19 17:21:03 +0530` | `Initial commit` | `README.md` |
| `0ecc723` | `2026-12-19 23:10:55 +0530` | `initial project setup` | `.gitignore`, `requirements.txt` |
| `07cf6be` | `2026-12-19 23:33:39 +0530` | `Merge branch 'main' of https://github.com/Noelmass/network-threat-detection` | Merge commit |
| `88d1819` | `2026-12-20 08:51:03 +0530` | `AGENTS.MD` | `AGENTS.md` |
| `f569a7c` | `2026-12-20 08:58:18 +0530` | `Add PCAP inventory and validation` | `src/pcap/__init__.py`, `src/pcap/inventory.py`, `tests/test_pcap_inventory.py` |

## Current Environment Status

- **Python `.venv`:** Present and isolated (`include-system-site-packages = false`), Python `3.13.5`.
- **Dependency check:** `pip check` reported `No broken requirements found.`
- **Wireshark CLI tools:** `tshark`, `mergecap`, `editcap`, and `capinfos` (`4.4.19`) available on `PATH`.
- **Missing CLI tools:** `zeek` and `cicflowmeter` were not found on `PATH` during inspection (`/opt` was inaccessible in the sandbox view).
- **Missing future Python packages:** `scikit-learn`, `joblib`, `streamlit`, `plotly` are not installed yet (not needed for Stage 1).

See [`ENVIRONMENT.md`](ENVIRONMENT.md) for complete versions and details.

## Last Known Successful Tests

- **Command:** `.venv/bin/python -m pytest -v tests/test_pcap_inventory.py`
- **Date:** `2026-12-20`
- **Result:** `16 passed in 3.25s` (0 failed, 0 skipped)
- **Scope caveat:** Tests ran only against synthetic offline captures generated via Scapy's `wrpcap()` / `wrpcapng()` inside temporary directories; no real sample PCAP files existed in the repository.
- **Note for next agent:** Treat this as a previously reported result and re-run pytest when resuming (see [`NEXT_AGENT_START_HERE.md`](NEXT_AGENT_START_HERE.md)).
