# Technical Decisions

This log records architectural and workflow decisions along with their source (**User Decision** vs. **AI Recommendation** vs. **Observed Fact**).

---

### TD-01: Parrot OS in VMware Workstation Instead of WSL2
- **Source:** User Decision (documented in `AGENTS.md` and project requirements)
- **Decision:** Develop inside a Parrot OS virtual machine running on VMware Workstation rather than WSL2.
- **Reasoning:** Provides native Linux tooling and predictable compatibility with Wireshark CLI utilities (`tshark`, `mergecap`, `editcap`, `capinfos`), Zeek, and CICFlowMeter in an isolated lab VM environment.

### TD-02: Strictly Offline PCAP Processing Instead of Live Capture
- **Source:** User Decision (`AGENTS.md` Section 1 & Section 6)
- **Decision:** All analysis operates exclusively on saved `.pcap`/`.pcapng` files; live sniffing, sockets, `send()`/`sendp()`, `sniff()`, `tcpreplay`, active scanning, and payload decryption are prohibited.
- **Reasoning:** Keeps the project strictly passive, safe, reproducible, and legally/ethically bounded within a controlled lab setting.

### TD-03: Synthetic and Labelled Public Traffic Sources
- **Source:** User Decision (project objective & `AGENTS.md` Section 7)
- **Decision:** Use controlled offline captures combining benign and simulated/labelled public malicious traffic, with source captures preserved unchanged and expected labels tracked in a separate scenario manifest.
- **Reasoning:** Ensures reproducibility, prevents leakage of ground-truth labels into ML input features, and avoids generating real attack traffic on networks.

### TD-04: Offline Event Replay Instead of Packet Retransmission
- **Source:** User Decision (`AGENTS.md` Sections 6 & 10)
- **Decision:** Simulate streaming/temporal detection using **event replay** over structured extracted events rather than retransmitting raw packets with `tcpreplay` or Scapy.
- **Reasoning:** Satisfies the strictly passive constraint while allowing deterministic end-to-end testing of detection, alerting, storage, and dashboard components.

### TD-05: Python Architecture Instead of React / TypeScript / Node.js
- **Source:** User Decision (`AGENTS.md` Section 3 & Section 4)
- **Decision:** Implement the entire stack in Python (Scapy, Pandas, NumPy, Scikit-learn, Joblib, SQLite, Streamlit, Plotly). React, TypeScript, and Node.js must not be introduced.
- **Reasoning:** Keeps the architecture unified, lightweight, and well-suited to data science, PCAP tooling, and single-language maintenance.

### TD-06: Google AI Studio Build Mode Unsuitable; Antigravity as Primary Agent
- **Source:** User Decision (stated in project context)
- **Decision:** Google AI Studio's Build mode was deemed unsuitable for this Python/Linux PCAP implementation; **Antigravity** is used as the primary implementation agent.
- **Reasoning:** The project requires direct Linux CLI/tool integration (`tshark`, `mergecap`, `editcap`, `capinfos`, future Zeek/CICFlowMeter), local `.venv` Python 3.13 execution, and incremental Git-backed module development.

### TD-07: GitHub as Persistent Source Code and Documentation Repository
- **Source:** User Decision (project setup & Task 4)
- **Decision:** Store source code, tests, `AGENTS.md`, and `docs/agent_handoff/` in GitHub so development can continue across different Antigravity accounts without losing context.
- **Reasoning:** Mitigates usage-limit interruptions and ensures an auditable history of code, decisions, and instructions. Large PCAPs, datasets, `.venv/`, and `.joblib` models stay out of Git via `.gitignore`.

### TD-08: Package Name `src/pcap/` (Not `pcap_manager`)
- **Source:** User Decision (Task 2 prompt)
- **Decision:** Place PCAP management modules under `src/pcap/` rather than the AI-suggested `src/pcap_manager/`.
- **Reasoning:** Explicit user constraint during Task 2 approval (`"Do not use the alternative directory name pcap_manager."`).

### TD-09: Subprocess Safety & Timeout Policy
- **Source:** User Decision (`AGENTS.md` Section 8) + Implementation Detail (Task 2)
- **Decision:** All CLI tool invocations use `subprocess.run(..., shell=False, capture_output=True, text=True, check=False, timeout=timeout_seconds)` with configurable positive timeouts (`DEFAULT_TIMEOUT_SECONDS = 30.0`).
- **Reasoning:** Prevents shell injection, hangs on malformed/large captures, and silent failures.

### TD-10: `capinfos -S` Epoch Timestamps Normalized to UTC ISO-8601
- **Source:** Implementation Detail (Task 2 — AI choice, executed and tested)
- **Decision:** Invoke `capinfos` with `-M -t -s -c -a -e -u -S -C` and convert epoch seconds (`-S`) to timezone-aware UTC ISO-8601 strings (`None` when `n/a`).
- **Reasoning:** Default `capinfos -a/-e` output uses local VM timezone (`+05:30` observed during testing). Using `-S` + UTC ISO-8601 makes output deterministic and machine-parseable across machines/timezones.

### TD-11: Full-File `tshark -r <file> -n -q` Read Verification
- **Source:** Implementation Detail (Task 2 — AI choice, executed and tested)
- **Decision:** Verify capture readability with `tshark -r <file> -n -q` (no `-c 1` cap, no DNS resolution via `-n`, quiet output via `-q`).
- **Reasoning:** Reading the whole file catches mid-file truncation or corruption that `-c 1` would miss, while `-q` avoids buffering large packet dumps and `-n` keeps processing strictly offline without name lookups.

### TD-12: PCAP Builder Design (`src/pcap/builder.py`)
- **Source:** AI Recommendation (`TASK-003` proposal), approved with 4 user adjustments and **IMPLEMENTED** (commit `907d83f`).
- **Implemented approach:**
  - Created `src/pcap/builder.py` and `tests/test_pcap_builder.py` without modifying `src/pcap/inventory.py` or `src/pcap/__init__.py`.
  - Reuses `inventory.validate_pcap()` for both pre-build source checks and post-merge PCAPNG verification.
  - Keeps a local `_run_command` helper in `builder.py` instead of importing private `_run_command` from `inventory.py`.
  - Adds transactional overwrite safety (same-filesystem backups + rollback on failure), same-filesystem `tempfile.TemporaryDirectory(dir=...)` staging, portable manifest paths (project-relative inside repo, bare filename outside), and strict `.pcapng` extension & format enforcement.
  - Rejects output/manifest collisions with any source path even when `overwrite=True`.
- **Status:** Implemented (`tests/test_pcap_builder.py`: initial `11 passed, 3 failed`, final `14 passed, 0 failed`; full suite not yet rerun together).

### TD-13: Final Four-Module Detection Scope & Excluded Categories
- **Source:** User Decision (`2026-12-20`)
- **Decision:** Prototype implements **exactly four** detection modules:
  1. DDoS Detection
  2. Botnet C2 Beaconing Detection
  3. DGA Domain Detection
  4. Port Scanning Detection
  Categories **completely out of scope**: DNS Tunnelling, Malware Inside Encrypted Sessions, and Data Exfiltration.
- **Reasoning:** Keeps prototype scope focused, demonstrable, and aligned with verified datasets and reproducible offline features. No placeholders, models, or dashboard entries may be built for excluded categories.

### TD-14: Approved Detection Approaches & Feature-Matching Rule
- **Source:** User Decision (`2026-12-20`)
- **Decision:**
  - **DDoS / Port Scanning:** Statistical flow-window / fan-out analysis, plus ML (e.g., optional Random Forest for port scanning) only when compatible labelled training data matches runtime inference features.
  - **Botnet C2 Beaconing:** Inter-arrival intervals, coefficient of variation, and destination consistency against CTU-13 Scenario 42 (supplementary: CTU Mixed Capture 1); synthetic fixtures allowed for unit logic if clearly labelled synthetic.
  - **DGA:** Character-level TF-IDF n-grams + Logistic Regression trained on `dga_domains_sample.csv` (entropy as supporting evidence), keeping CSV training strictly separate from packet-level testing against CTU Normal DNS.
  - **No premature ML lock-in:** Do not commit to a specific ML model if training features cannot be reproduced at inference time.
  - **TLS/unnecessary protocols:** Do not extract TLS or unrelated protocols as separate detection features.

### TD-15: Traffic Corpus Scope & Deferred Datasets
- **Source:** User Decision (`2026-12-20`)
- **Decision:** Use the 5 verified captures (`CIC-IDS2017 Friday`, `CTU-13 Scenario 42`, `CTU Mixed Capture 1`, `CTU Normal DNS`, `CTU-Normal-20`) plus `dga_domains_sample.csv`. **Defer `CIC-Bell-DNS-EXF-2021`** (do not download or use). Do not acquire additional datasets without explicit user approval. Preserve original captures unchanged; keep `CTU-Normal-20` on relative timestamps during future replay.

### TD-16: Zeek Log Scope & Executable Resolution
- **Source:** User Decision + Validation Observation (`2026-12-20`)
- **Decision:** Run Zeek (`8.0.12`) strictly offline (`-r` with `LogAscii::use_json=T`), resolve the absolute executable path `/opt/zeek/bin/zeek` when `PATH` lookup is unavailable, and **consume only `conn.log` and `dns.log`**. Ignore all other Zeek-generated logs (`ssl.log`, `x509.log`, `http.log`, `files.log`, `pe.log`, etc.).
- **Reasoning:** Default shell `PATH` lookup for `zeek` is inconsistent, and excluding extra protocol logs preserves the approved four-module detection scope (no TLS/encrypted-session features).

### TD-17: CICFlowMeter Offline Execution & `TZ=UTC` Requirement
- **Source:** User Decision + Validation Observation (`2026-12-20`)
- **Decision:** Run `cicflowmeter==0.5.0` strictly in offline file mode (`-f`) with **`TZ=UTC`** set in the process environment. Account for the local patch in `.venv/lib/python3.13/site-packages/cicflowmeter/sniffer.py` (backup at `sniffer.py.bak`) when maintaining or reinstalling `.venv`.
- **Reasoning:** Ensures reproducible UTC timestamps across flow CSV exports (matching UTC normalization in `inventory.py` and Zeek logs) and avoids CLI argument mismatch errors in `create_sniffer()`.
