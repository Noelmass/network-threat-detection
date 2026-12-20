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
   - Read `src/pcap/__init__.py`, `src/pcap/inventory.py`, and `tests/test_pcap_inventory.py` if working on PCAP modules.
4. **Verify the current Git status and recent history.**
   - Run `git status -sb` and `git log -n 5 --oneline`.
   - Confirm whether `docs/agent_handoff/` has been committed and whether any new commits were added since `f569a7c`.
5. **Verify the actual Python environment.**
   - Run `.venv/bin/python --version` (expected `Python 3.13.5`).
   - Run `.venv/bin/python -m pip list` and `.venv/bin/python -m pip check` if dependencies matter.
   - Check tool availability (`tshark`, `mergecap`, `editcap`, `capinfos`, `zeek`, `cicflowmeter`) if relevant to your task.
6. **Compare the documented state with the actual code.**
   - Do not blindly trust docs if commits, files, or tool installations changed after `2026-12-20`.
   - Flag any discrepancy to the user before editing files.
7. **Identify the last completed implementation task.**
   - As of `2026-12-20`: **PCAP Inventory and Validation** (`TASK-002`, commit `f569a7c`) — `src/pcap/__init__.py`, `src/pcap/inventory.py`, `tests/test_pcap_inventory.py`.
8. **Identify the next pending task.**
   - As of `2026-12-20`: **Offline PCAP Builder** (`TASK-003`) — create **only** `src/pcap/builder.py` and `tests/test_pcap_builder.py` reusing `src/pcap/inventory.py`.
   - Status: Interfaces were already proposed in [`AGENT_RESPONSE_ARCHIVE.md`](AGENT_RESPONSE_ARCHIVE.md#response-3--offline-pcap-builder-interface-proposal-task-003-2026-12-20) (exact user requirements in [`PROMPT_ARCHIVE.md`](PROMPT_ARCHIVE.md#task-3--offline-pcap-builder-interface-proposal)). **Check with the user whether those proposed interfaces are approved before writing code.**
9. **Never assume an earlier agent's implementation is correct without testing it.**
   - Before building on top of `src/pcap/inventory.py`, re-run:
     ```bash
     .venv/bin/python -m pytest -v tests/test_pcap_inventory.py
     ```
   - Confirm actual output yourself (previously reported as `16 passed in 3.25s` on `2026-12-20`).
10. **Never redesign the architecture without explicit approval.**
    - Do not rename `src/pcap/` (specifically do not use `pcap_manager`).
    - Do not modify `src/pcap/inventory.py` unless a genuine compatibility issue is found — explain and get approval first.
    - Do not introduce React, TypeScript, Node.js, or alternative architectures.
    - Do not build replay, ML, extraction, or dashboard modules until requested.
11. **Continue incrementally following `AGENTS.md` Section 9.**
    - Inspect → Propose → List exact files → Identify dependencies → **Wait for explicit user approval** → Implement only approved scope → Run tests → Report actual results → Explain how to execute.

---

## Quick Snapshot (as of `2026-12-20`)

| Item | Value |
| --- | --- |
| Branch / HEAD before handoff commit | `main...origin/main` at `f569a7c` |
| Python | `.venv/bin/python` (`Python 3.13.5`) |
| Installed Wireshark CLI tools | `tshark`, `mergecap`, `editcap`, `capinfos` (`4.4.19`) |
| Missing CLI tools | `zeek`, `cicflowmeter` |
| Last completed code task | `TASK-002` — PCAP inventory & validation (`src/pcap/inventory.py`, 16 tests previously passed) |
| Next pending code task | `TASK-003` — Offline PCAP builder (`src/pcap/builder.py`, `tests/test_pcap_builder.py`) — awaiting interface approval |
| Dependencies needed for `TASK-003` | None |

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
