# Next Agent — Start Here

Read this file right after [`../../AGENTS.md`](../../AGENTS.md). It tells you exactly how to resume the **Network Threat Detection System** cleanly from the current repository state.

---

## Mandatory Resume Checklist

Do **not** skip any step or start writing code before completing steps 1–8.

1. **Read root [`../../AGENTS.md`](../../AGENTS.md) first.**
   - Obey all strict boundaries: Python-only stack (no React/TS/Node.js), strictly offline passive analysis (no sockets, sniffing, `send()`/`sendp()`, `tcpreplay`, scanning, or payload decryption), `.venv/bin/python` only (no `sudo pip` or `--break-system-packages`), `pathlib`, `subprocess(..., shell=False, timeout=...)`, and the Section 9 approval workflow.
2. **Read all files in `docs/agent_handoff/`** in the order given in [`README.md`](README.md).
3. **Inspect the actual repository before implementing anything.**
   - List files (`find . -maxdepth 4 -not -path './.git/*' -not -path './.venv/*' | sort`).
   - Read `run.py`, `src/ingestion/zeek_runner.py`, `src/processing/replay.py`, `src/detection/*.py`, and `src/web/*.py` as relevant to your task.
4. **Verify the current Git status and recent history.**
   - Run `git status -sb` and `git log -n 5 --oneline`.
   - Confirm whether the `TASK-013`–`TASK-014` prototype & cleanup changes have been committed on top of `31a5e4d`.
5. **Verify the actual Python environment.**
   - Run `.venv/bin/python --version` (expected `Python 3.13.5`).
   - Run `.venv/bin/python -m pip check` if dependencies matter.
   - Note: Active runtime uses **Zeek `8.0.12`** (`/opt/zeek/bin/zeek`, `conn.log`/`dns.log` only) and **`Flask==3.1.3`** (`.venv`, declared in `requirements.txt`). `cicflowmeter==0.5.0` remains installed with its local patch in `.venv` untouched, but is no longer required by the application.
6. **Compare the documented state with the actual code.**
   - Do not blindly trust docs if commits, files, or tool installations changed after `2026-12-21`.
   - Flag any discrepancy to the user before editing files.
7. **Identify the last completed tasks.**
   - **TASK-013** — Restructured Flask + Zeek offline PCAP replay dashboard prototype (`run.py`, `src/ingestion/`, `src/detection/`, `src/processing/`, `src/web/`, `tests/test_detectors.py`, `tests/test_zeek_runner.py`, `tests/test_web_replay.py`).
   - **TASK-014** — Cleanup of obsolete `src/pcap/` modules (`__init__.py`, `inventory.py`, `builder.py`), their dedicated tests (`test_pcap_inventory.py`, `test_pcap_builder.py`), and unused entries in `requirements.txt`; `SUPPORTED_EXTENSIONS` moved into `src/ingestion/zeek_runner.py`.
8. **Identify what comes next.**
   - Prototype is runnable via `.venv/bin/python run.py` (`http://127.0.0.1:5000`). Ask the user what refinement, demo prep, or test adjustment to approve next.
9. **Never assume an earlier agent's implementation is correct without testing it.**
   - Re-run the active test suite before making changes:
     ```bash
     .venv/bin/python -m pytest -v
     ```
   - Latest expected result after `TASK-014`: **`12 passed`** (`test_detectors.py`: 5, `test_zeek_runner.py`: 4, `test_web_replay.py`: 3).
10. **Never redesign the architecture or expand scope without explicit approval.**
    - Implement **exactly four** approved modules only: **DDoS**, **Botnet C2 Beaconing**, **DGA Domain**, **Port Scanning** (rule/heuristic only, no custom ML training).
    - **Excluded (do not implement placeholders, models, or dashboard entries):** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration.
    - **Deferred:** `CIC-Bell-DNS-EXF-2021` (do not download or use). Do not acquire further datasets without explicit user approval.
    - Keep `CTU-Normal-20` unchanged and use **relative timestamps** during offline replay.
    - Do not introduce React, TypeScript, Node.js, databases, or authentication without approval.
11. **Continue incrementally following `AGENTS.md` Section 9.**
    - Inspect → Propose → List exact files → Identify dependencies → **Wait for explicit user approval** → Implement only approved scope → Run tests → Report actual results → Explain how to execute.

---

## Quick Snapshot (as of `2026-12-20`)

| Item | Value |
| --- | --- |
| Branch / HEAD | `main...origin/main` at `31a5e4d` (uncommitted Task 13 prototype & Task 14 cleanup) |
| Python | `.venv/bin/python` (`Python 3.13.5`) |
| Installed Wireshark CLI tools | `tshark`, `mergecap`, `editcap`, `capinfos` (`4.4.19`) |
| Active runtime tools | `zeek 8.0.12` (`/opt/zeek/bin/zeek`, `conn.log`/`dns.log` only), `Flask 3.1.3` (`.venv`, declared in `requirements.txt`) |
| Optional / legacy tool | `cicflowmeter==0.5.0` (`.venv`, patched — **no longer required** in primary workflow) |
| Detection scope (exact) | **In:** DDoS, Botnet C2 Beaconing, DGA Domain, Port Scanning (rule/heuristic only, no ML training). **Out:** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration. |
| Last completed code task | `TASK-014` — Cleanup of obsolete `src/pcap/` modules, their tests, and unused `requirements.txt` entries |
| Complete pytest suite status | Verified after cleanup (see `PROJECT_STATE.md` / `TASK_HISTORY.md`) — 12 active tests |
| Run command | `.venv/bin/python run.py` → `http://127.0.0.1:5000` |

---

## After Completing Your Task

Before finishing each future task, update (preserving prior history):
- [`PROJECT_STATE.md`](PROJECT_STATE.md)
- [`TASK_HISTORY.md`](TASK_HISTORY.md)
- [`PROMPT_ARCHIVE.md`](PROMPT_ARCHIVE.md)
- [`AGENT_RESPONSE_ARCHIVE.md`](AGENT_RESPONSE_ARCHIVE.md)
- [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)
- [`NEXT_AGENT_START_HERE.md`](NEXT_AGENT_START_HERE.md)

Update [`ENVIRONMENT.md`](ENVIRONMENT.md), [`ARCHITECTURE.md`](ARCHITECTURE.md), and [`TECHNICAL_DECISIONS.md`](TECHNICAL_DECISIONS.md) as needed when tools, dependencies, architecture, or decisions change.
