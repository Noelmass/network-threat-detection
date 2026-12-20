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
   - Confirm whether the `TASK-010`–`TASK-012` documentation updates have been committed and whether any new commits were added since `e81daa5`.
5. **Verify the actual Python environment.**
   - Run `.venv/bin/python --version` (expected `Python 3.13.5`).
   - Run `.venv/bin/python -m pip list` and `.venv/bin/python -m pip check` if dependencies matter.
   - Note: Zeek (`8.0.12`, `/opt/zeek/bin/zeek`) and CICFlowMeter (`0.5.0`, `.venv`) are **already installed and validated** offline — see [`ENVIRONMENT.md`](ENVIRONMENT.md) (including `PATH`, `TZ=UTC`, and `sniffer.py` patch caveats).
6. **Compare the documented state with the actual code.**
   - Do not blindly trust docs if commits, files, or tool installations changed after `2026-12-20`.
   - Flag any discrepancy to the user before editing files.
7. **Identify the last completed tasks.**
   - Code: **TASK-003 — Offline PCAP Builder** (`IMPLEMENTED`, commit `907d83f`) — `src/pcap/builder.py` and `tests/test_pcap_builder.py`; previous code task: **TASK-002 — PCAP Inventory and Validation** (commit `f569a7c`).
   - Corpus & Scope: **TASK-008 / TASK-009** (committed in `e81daa5`) — final 4-module detection scope locked in, 5 acquired PCAP/PCAPNG captures validated, `dga_domains_sample.csv` verified, `CTU-Normal-20` anomaly preserved, `CIC-Bell-DNS-EXF-2021` deferred.
   - Tool Validations: **TASK-010** — Zeek `8.0.12` validated offline on CTU Botnet 42; CICFlowMeter `0.5.0` validated offline (`-f`, `TZ=UTC`) on CTU Normal DNS and CTU Botnet 42 (see [`ENVIRONMENT.md`](ENVIRONMENT.md) and [`TASK_HISTORY.md`](TASK_HISTORY.md)).
   - Full test suite: **TASK-012** — `.venv/bin/python -m pytest -v` passed (**`30 passed in 10.72s`**, 0 failed, 0 skipped).
8. **Identify the next pending task.**
   - **Offline Network Traffic Extraction implementation** (extraction wrappers and pipeline integration are **still pending**):
     - Propose interfaces for the offline Zeek wrapper (`/opt/zeek/bin/zeek` fallback, `-r` JSON mode, consume only `conn.log` and `dns.log`) and CICFlowMeter wrapper (offline `-f`, mandatory `TZ=UTC`, reproducible strategy for the local `sniffer.py` patch and `requirements.txt` gap).
     - Inspect runtime feature schemas across remaining captures (e.g., `CIC-IDS2017 Friday`, `CTU-Normal-20`).
   - **Wait for explicit user approval** before updating `requirements.txt` or writing extraction code.
9. **Never assume an earlier agent's implementation is correct without testing it.**
   - Re-run the complete test suite before building on top of `src/pcap/`:
     ```bash
     .venv/bin/python -m pytest -v
     ```
   - Latest verified run (`TASK-012`, `2026-12-20`): **`30 passed in 10.72s`** (0 failed, 0 skipped — `tests/test_pcap_builder.py`: 14, `tests/test_pcap_inventory.py`: 16).
10. **Never redesign the architecture or expand scope without explicit approval.**
    - Implement **exactly four** approved modules only: **DDoS**, **Botnet C2 Beaconing**, **DGA Domain**, **Port Scanning**.
    - **Excluded (do not implement placeholders, models, or dashboard entries):** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration.
    - **Deferred:** `CIC-Bell-DNS-EXF-2021` (do not download or use). Do not acquire further datasets without explicit user approval.
    - Keep `CTU-Normal-20` unchanged and use **relative timestamps** during future offline replay.
    - Do not rename `src/pcap/` (do not use `pcap_manager`), do not modify `src/pcap/inventory.py` without approval, and do not introduce React, TypeScript, or Node.js.
11. **Continue incrementally following `AGENTS.md` Section 9.**
    - Inspect → Propose → List exact files → Identify dependencies → **Wait for explicit user approval** → Implement only approved scope → Run tests → Report actual results → Explain how to execute.

---

## Quick Snapshot (as of `2026-12-20`)

| Item | Value |
| --- | --- |
| Branch / HEAD | `main...origin/main` at `e81daa5` (uncommitted Task 11–12 doc updates) |
| Python | `.venv/bin/python` (`Python 3.13.5`) |
| Installed Wireshark CLI tools | `tshark`, `mergecap`, `editcap`, `capinfos` (`4.4.19`) |
| Extraction tools (validated) | `zeek 8.0.12` (`/opt/zeek/bin/zeek`, CTU Botnet 42), `cicflowmeter==0.5.0` (`.venv`, offline `-f` with `TZ=UTC`, CTU Normal DNS & CTU Botnet 42; local `sniffer.py` patch, not yet in `requirements.txt`) |
| Optional missing CLI tools | `clamscan`, `freshclam`, `sigtool` (ClamAV) |
| Detection scope (exact) | **In:** DDoS, Botnet C2 Beaconing, DGA Domain, Port Scanning. **Out:** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration. |
| Traffic corpus | 5 PCAP/PCAPNG captures verified (incl. `Friday-WorkingHours.pcapng`) + `dga_domains_sample.csv` verified; `CIC-Bell-DNS-EXF-2021` deferred; `CTU-Normal-20` `ANOMALOUS_EPOCH_TIMESTAMPS` preserved |
| Last completed code task | `TASK-003` — Offline PCAP builder (`src/pcap/builder.py`, **IMPLEMENTED**) |
| Complete pytest suite status | **Verified (`TASK-012`, `2026-12-20`)** — **`30 passed in 10.72s`** (0 failed, 0 skipped) |
| Next development task | Propose & implement offline extraction wrappers (`conn.log`/`dns.log` only for Zeek; `-f` + `TZ=UTC` and reproducible integration decision for CICFlowMeter) and inspect runtime feature schemas |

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
