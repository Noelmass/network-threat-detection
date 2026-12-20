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
   - Confirm whether the `TASK-006`–`TASK-009` documentation/corpus updates have been committed and whether any new commits were added since `62305da`.
5. **Verify the actual Python environment.**
   - Run `.venv/bin/python --version` (expected `Python 3.13.5`).
   - Run `.venv/bin/python -m pip list` and `.venv/bin/python -m pip check` if dependencies matter.
   - Check tool availability (`tshark`, `mergecap`, `editcap`, `capinfos`, `zeek`, `cicflowmeter`) if relevant to your task.
6. **Compare the documented state with the actual code.**
   - Do not blindly trust docs if commits, files, or tool installations changed after `2026-12-20`.
   - Flag any discrepancy to the user before editing files.
7. **Identify the last completed tasks.**
   - Code: **TASK-003 — Offline PCAP Builder** (`IMPLEMENTED`, commit `907d83f`) — `src/pcap/builder.py` and `tests/test_pcap_builder.py`; previous code task: **TASK-002 — PCAP Inventory and Validation** (commit `f569a7c`).
   - Corpus & Scope: **TASK-008 / TASK-009** — final 4-module detection scope locked in, 5 acquired PCAP/PCAPNG captures validated (including `CIC-IDS2017 Friday` full verification), `dga_domains_sample.csv` verified, `CTU-Normal-20` timestamp anomaly preserved, `CIC-Bell-DNS-EXF-2021` deferred, `docs/TRAFFIC_CORPUS.md` and `data/manifests/corpus_sources.yaml` created, and `docs/security/DATASET_ARTIFACT_AUDIT.md` completed with post-download addendum.
8. **Identify the next pending task.**
   - Optional verification: run the **complete pytest suite** (`.venv/bin/python -m pytest -v`) — still pending since `TASK-003`.
   - **Next development stage (`AGENTS.md` Section 10):** **OFFLINE NETWORK TRAFFIC EXTRACTION**:
     - Zeek installation and offline PCAP analysis (`-r` mode; connection metadata and DNS events for DGA; do not build separate TLS detection features).
     - CICFlowMeter installation and offline flow extraction (for DDoS and port scanning).
     - Inspection of actual runtime feature schemas.
   - Propose tool installation and integration interfaces and **wait for explicit user approval** before installing anything or writing extraction code.
9. **Never assume an earlier agent's implementation is correct without testing it.**
   - Before building on top of `src/pcap/`, run the **complete test suite**:
     ```bash
     .venv/bin/python -m pytest -v
     ```
   - Previously reported individual runs (not yet rerun together):
     - `tests/test_pcap_inventory.py` (`TASK-002`): `16 passed in 3.25s`
     - `tests/test_pcap_builder.py` (`TASK-003`): initial `11 passed, 3 failed` (test assertion fixes only), final `14 passed, 0 failed in 7.56s`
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
| Branch / HEAD | `main...origin/main` at `62305da` (uncommitted Task 6–9 doc/manifest updates) |
| Python | `.venv/bin/python` (`Python 3.13.5`) |
| Installed Wireshark CLI tools | `tshark`, `mergecap`, `editcap`, `capinfos` (`4.4.19`) |
| Missing CLI tools | `zeek`, `cicflowmeter` (and optional AV tools `clamscan`, `freshclam`, `sigtool`) |
| Detection scope (exact) | **In:** DDoS, Botnet C2 Beaconing, DGA Domain, Port Scanning. **Out:** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration. |
| Traffic corpus | 5 PCAP/PCAPNG captures verified (incl. `Friday-WorkingHours.pcapng`) + `dga_domains_sample.csv` verified; `CIC-Bell-DNS-EXF-2021` deferred; `CTU-Normal-20` `ANOMALOUS_EPOCH_TIMESTAMPS` preserved |
| Last completed code task | `TASK-003` — Offline PCAP builder (`src/pcap/builder.py`, **IMPLEMENTED**; final builder run: `14 passed, 0 failed`) |
| Complete pytest suite status | **Still pending** — run `.venv/bin/python -m pytest -v` |
| Next development stage | **OFFLINE NETWORK TRAFFIC EXTRACTION** (Zeek + CICFlowMeter install/config, conn & DNS extraction for DGA, flow features for DDoS/port scanning, runtime schema inspection) |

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
