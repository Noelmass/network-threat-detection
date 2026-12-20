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
   - Read `src/pcap/__init__.py`, `src/pcap/inventory.py`, `src/pcap/builder.py`, `tests/test_pcap_inventory.py`, and `tests/test_pcap_builder.py` if working on PCAP modules.
4. **Verify the current Git status and recent history.**
   - Run `git status -sb` and `git log -n 5 --oneline`.
   - Confirm whether the `TASK-005` handoff doc updates have been committed and whether any new commits were added since `907d83f`.
5. **Verify the actual Python environment.**
   - Run `.venv/bin/python --version` (expected `Python 3.13.5`).
   - Run `.venv/bin/python -m pip list` and `.venv/bin/python -m pip check` if dependencies matter.
   - Check tool availability (`tshark`, `mergecap`, `editcap`, `capinfos`, `zeek`, `cicflowmeter`) if relevant to your task.
6. **Compare the documented state with the actual code.**
   - Do not blindly trust docs if commits, files, or tool installations changed after `2026-12-20`.
   - Flag any discrepancy to the user before editing files.
7. **Identify the last completed implementation task.**
   - As of `2026-12-20`: **TASK-003 — Offline PCAP Builder** (`IMPLEMENTED`, commit `907d83f`) — `src/pcap/builder.py` and `tests/test_pcap_builder.py`.
   - Previous completed code task: **TASK-002 — PCAP Inventory and Validation** (commit `f569a7c`) — `src/pcap/__init__.py`, `src/pcap/inventory.py`, `tests/test_pcap_inventory.py`.
8. **Identify the next pending task.**
   - First verify the **complete test suite** (not yet rerun together after `TASK-003`).
   - Then ask the user which next stage/task to approve (for example: installing/configuring Zeek and CICFlowMeter, creating `data/` directories and validating against real sample captures, optionally updating `src/pcap/__init__.py`, or implementing offline traffic extraction).
   - Note: `ARCHITECTURE.md` and `TECHNICAL_DECISIONS.md` were not updated in `TASK-005`, so rely on `PROJECT_STATE.md` / actual repository code for `TASK-003` status.
9. **Never assume an earlier agent's implementation is correct without testing it.**
   - Before building on top of `src/pcap/`, run the **complete test suite**:
     ```bash
     .venv/bin/python -m pytest -v
     ```
   - Previously reported individual runs (not yet rerun together):
     - `tests/test_pcap_inventory.py` (`TASK-002`): `16 passed in 3.25s`
     - `tests/test_pcap_builder.py` (`TASK-003`): initial `11 passed, 3 failed` (test assertion fixes only), final `14 passed, 0 failed in 7.56s`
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
| Branch / HEAD before doc update | `main...origin/main` at `907d83f` |
| Python | `.venv/bin/python` (`Python 3.13.5`) |
| Installed Wireshark CLI tools | `tshark`, `mergecap`, `editcap`, `capinfos` (`4.4.19`) |
| Missing CLI tools | `zeek`, `cicflowmeter` |
| Last completed code task | `TASK-003` — Offline PCAP builder (`src/pcap/builder.py`, **IMPLEMENTED**; final builder run: `14 passed, 0 failed`) |
| Complete test suite status | **Not yet rerun** after `TASK-003` |
| Next action | Run `.venv/bin/python -m pytest -v` and confirm the next approved task with the user |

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
