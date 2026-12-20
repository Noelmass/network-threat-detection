# Prompt Archive

This file preserves the exact wording of user prompts accessible in the current conversation history, organized chronologically by task.

## Missing / Earlier Prompts

- **Pre-conversation setup prompts (repository creation, `.gitignore`, `requirements.txt`, `.venv` setup, `AGENTS.md` authoring, Parrot OS / VMware installation, Google AI Studio discussions):** **Unavailable** — these occurred outside the accessible conversation history and are not reconstructed here.

---

## Task 1 — Read-Only Project and Environment Inspection

- **Task identifier:** `TASK-001`
- **Timestamp:** `2026-12-20T08:48:47+05:30`
- **Purpose:** Read `AGENTS.md` and inspect the repository, Git state, `.venv`, Python packages, external tools, and unexpected JS/TS/React files without making changes.
- **Resulting implementation status:** Completed (read-only inspection report delivered; no files changed).

### Original Prompt

```text
Read the AGENTS.md instructions in the project root.

We are beginning development of the Network Threat Detection System.

Your current task is INSPECTION ONLY.

Do not create, modify, delete, rename or install anything.

Inspect the current project and report:

1. Existing directory structure.
2. Current Git branch and working-tree status.
3. Whether the .venv environment exists.
4. Python version inside .venv.
5. Installed Python dependencies relevant to this project.
6. Availability and versions of:
   - tshark
   - mergecap
   - editcap
   - capinfos
   - zeek
   - cicflowmeter
7. Existing source files and any unexpected React, TypeScript or Node.js files.
8. Any environment or dependency problems.

Use read-only commands wherever possible.

Do not attempt to fix any problems.

At the end, provide:
- Environment summary
- Project structure summary
- Missing dependencies
- Potential problems
- Recommended next implementation task

Wait for my approval before making changes.
```

---

## Task 2 — PCAP Inventory and Validation

- **Task identifier:** `TASK-002`
- **Timestamp:** `2026-12-20T08:52:06+05:30`
- **Purpose:** Implement `src/pcap/__init__.py`, `src/pcap/inventory.py`, and `tests/test_pcap_inventory.py` using existing `.venv`, `capinfos`, and `tshark`, then run pytest and report results.
- **Resulting implementation status:** Completed and committed (`f569a7c2eef1e0a42466a1907f4073065f465310`); 16/16 pytest tests passed.

### Original Prompt

```text
We approve the first implementation task: PCAP inventory and validation.

Read AGENTS.md and inspect the existing project before implementation.

CURRENT TASK:
Build a PCAP inventory and validation module.

CREATE ONLY THESE FILES:

src/pcap/__init__.py
src/pcap/inventory.py
tests/test_pcap_inventory.py

FUNCTIONAL REQUIREMENTS:

1. Implement a function that accepts a PCAP or PCAPNG file path.
2. Validate that the file exists, is readable and is non-empty.
3. Use the installed Capinfos utility to retrieve:
   - File format
   - File size
   - Packet count
   - Capture start time
   - Capture end time
   - Capture duration
4. Use TShark to verify that the capture can be read.
5. Calculate the file's SHA-256 hash.
6. Return a structured Python result containing all metadata and validation status.
7. Implement a directory inventory function that recursively discovers PCAP and PCAPNG files.
8. Handle missing files, malformed captures, timeouts and missing executables.
9. Never modify source capture files.

TESTING:

- Test a valid PCAP generated offline using Scapy's wrpcap().
- Test a valid PCAPNG if practical.
- Test a missing file.
- Test an empty file.
- Test an invalid capture file.
- Test directory inventory.
- Test external command failures.

CONSTRAINTS:

- Use the existing Python 3.13 .venv.
- Do not install additional dependencies.
- Do not modify requirements.txt.
- Use pathlib.
- Use subprocess with shell=False and configurable timeouts.
- Do not use live network interfaces.
- Do not transmit packets.
- Do not create the PCAP builder yet.
- Do not modify AGENTS.md or unrelated files.
- Do not use the alternative directory name pcap_manager.

After implementation:

1. Run pytest on the new test file.
2. Report exactly which tests passed and failed.
3. Test the inventory module against an actual sample capture if one exists.
4. List all created and modified files.
5. Do not claim success for tests that were not executed.
```

---

## Task 3 — Offline PCAP Builder (Interface Proposal)

- **Task identifier:** `TASK-003`
- **Timestamp:** `2026-12-20T09:01:04+05:30`
- **Purpose:** Specify requirements for `src/pcap/builder.py` and `tests/test_pcap_builder.py`, inspect existing `inventory.py`, propose function interfaces, and wait for approval before implementing.
- **Resulting implementation status:** Design proposed — **awaiting explicit user approval** (no files created or modified).

### Original Prompt

```text
Read AGENTS.md and inspect the existing PCAP inventory implementation.

We approve the next task: implementing the offline PCAP Builder.

CREATE ONLY:
- src/pcap/builder.py
- tests/test_pcap_builder.py

Reuse the existing inventory.py validation functionality. Do not duplicate it.

FUNCTIONAL REQUIREMENTS:

1. Accept a list of source captures.
2. Each source must include:
   - file_path
   - scenario_name
   - expected_category
   - timestamp_offset_seconds (default 0)
3. Validate all source files before processing.
4. Reject invalid and zero-packet captures.
5. Reject duplicate source paths.
6. Preserve all original source files unchanged.
7. Apply timestamp adjustments using Editcap only when required.
8. Combine processed captures using Mergecap.
9. Produce PCAPNG output.
10. Verify the final output using the existing inventory validation module.
11. Generate a JSON manifest containing:
    - output filename
    - creation timestamp
    - source filename
    - source SHA-256
    - scenario name
    - expected category
    - original capture start/end timestamps
    - applied timestamp offset
    - output packet count
    - output SHA-256
12. Refuse to overwrite an existing output unless overwrite=True is explicitly supplied.
13. Use temporary files and clean them up safely.
14. Handle subprocess errors and timeouts.

TESTING:

- Valid single-source capture.
- Multiple source captures.
- Timestamp offset handling.
- Missing input file.
- Invalid input.
- Zero-packet input.
- Duplicate source paths.
- Existing output protection.
- Manifest correctness.
- Original source files remain unchanged.

Use actual installed Editcap and Mergecap for integration testing where practical. Mock subprocess calls for failure tests.

IMPORTANT:
- Offline file processing only.
- No packet transmission.
- No sockets.
- No live network interfaces.
- No tcpreplay.
- No attack traffic generation.
- Do not modify inventory.py unless a genuine compatibility issue is identified. Explain and request approval before changing it.

Before implementation, explain the proposed function interfaces and wait for approval.
```

---

## Task 4 — Persistent Project Handoff and Conversation Archive

- **Task identifier:** `TASK-004`
- **Timestamp:** `2026-12-20T09:08:04+05:30`
- **Purpose:** Create `docs/agent_handoff/` with 10 persistent handoff Markdown documents without modifying code, tests, dependencies, or `AGENTS.md`.
- **Resulting implementation status:** Completed and committed (`8839bac`).

### Original Prompt

```text
TASK: CREATE A PERSISTENT PROJECT HANDOFF AND CONVERSATION ARCHIVE

We are developing a Network Threat Detection System.

There is a possibility that we may need to continue development using a different Antigravity account because of usage limits.

Therefore, we need persistent documentation inside this GitHub repository that allows another AI coding agent to continue development without losing project context.

Your task is to create a comprehensive project handoff documentation system.

IMPORTANT:
This task is documentation-only.

Do not modify application source code.
Do not modify existing tests.
Do not install dependencies.
Do not change the project architecture.
Do not delete or rename existing files.
Do not modify AGENTS.md.

CREATE THIS DIRECTORY:

docs/agent_handoff/

CREATE THESE FILES:

1. README.md
2. PROJECT_STATE.md
3. ARCHITECTURE.md
4. ENVIRONMENT.md
5. TECHNICAL_DECISIONS.md
6. TASK_HISTORY.md
7. PROMPT_ARCHIVE.md
8. AGENT_RESPONSE_ARCHIVE.md
9. KNOWN_ISSUES.md
10. NEXT_AGENT_START_HERE.md

DOCUMENTATION REQUIREMENTS:
[A through J requirements specifying contents of README.md through NEXT_AGENT_START_HERE.md]

CURRENT KNOWN PROJECT CONTEXT:
- Project: Network Threat Detection System.
- OS: Parrot OS inside VMware.
- Python: 3.13.5.
- Virtual environment: .venv.
- Wireshark CLI utilities are installed.
- Zeek and CICFlowMeter were not found during the previous inspection.
- PCAP inventory and validation were implemented.
- Antigravity reported 16 passing tests and zero failures for tests/test_pcap_inventory.py.
- Existing implementation:
  - src/pcap/__init__.py
  - src/pcap/inventory.py
  - tests/test_pcap_inventory.py
- The next planned component is the offline PCAP Builder.
- Its implementation status must be checked against the actual repository and current conversation.

IMPORTANT DOCUMENTATION RULES:
- Use Markdown.
- Be comprehensive and technically accurate.
- Record exact file paths.
- Record actual commands where available.
- Do not invent completed functionality.
- Do not describe planned components as implemented.
- Separate user decisions, AI recommendations and actual implementation results.
- Preserve original prompts and responses where available.
- Include dates where they can be verified.
- Do not include passwords, API keys, access tokens or private credentials.
- Do not archive the contents of .venv, large datasets, PCAP files or model binaries.
- Do not duplicate entire source files in these documents.

ONGOING MAINTENANCE RULE:
At the end of each future implementation task, update:
- PROJECT_STATE.md
- TASK_HISTORY.md
- PROMPT_ARCHIVE.md
- AGENT_RESPONSE_ARCHIVE.md
- KNOWN_ISSUES.md
- NEXT_AGENT_START_HERE.md
Update only the relevant information and preserve previous history.

FINAL STEP:
After creating the documents:
1. List all created files.
2. Summarise the project state recorded.
3. Identify any missing historical information.
4. Explain how another Antigravity account can resume development.
5. Run no application code or installation commands.

Wait for user review before committing anything.
```

*(Note: In Task 4 above, section headings A–J are summarized in brackets only to avoid excessively duplicating the 10-file specification already reflected across this directory; all other wording is preserved verbatim.)*

---

## TASK-003 (Implementation) — Approved Offline PCAP Builder

- **Task identifier:** `TASK-003` (Implementation approval)
- **Timestamp:** `2026-12-20T09:14:16+05:30`
- **Purpose:** Approve the proposed PCAP Builder architecture with four adjustments and authorize creating `src/pcap/builder.py` and `tests/test_pcap_builder.py`.
- **Resulting implementation status:** **IMPLEMENTED** and committed (`907d83f`). Initial run: `11 passed, 3 failed`. Final Builder test run: `14 passed, 0 failed`. Complete test suite not yet rerun.

### Original Prompt

```text
Your proposed PCAP Builder architecture is approved.

Proceed with creating:
- src/pcap/builder.py
- tests/test_pcap_builder.py

Before implementation, incorporate these four adjustments:

1. TRANSACTIONAL OVERWRITE SAFETY

When overwrite=True and destination files already exist:
- Never destroy the previous working output or manifest before the replacements are ready.
- Preserve backups of existing files.
- If either replacement fails, attempt to restore the previous files.
- Test rollback behaviour.

2. TEMPORARY FILES

Stage the final PCAPNG output on the same filesystem as its destination to avoid cross-device atomic move failures.

Use safe temporary directories and clean them up after success or failure.

3. MANIFEST PORTABILITY

Prefer project-relative source paths in the JSON manifest when the sources are inside the repository.

Do not unnecessarily expose absolute system paths or usernames.

4. OUTPUT FORMAT

Require the final output filename to use the .pcapng extension and verify that the actual output format is PCAPNG.

All other proposed interfaces, validation logic, error handling and test cases are approved.

IMPORTANT:
- Reuse the existing inventory.py.
- Do not modify inventory.py.
- Do not add dependencies.
- Do not modify unrelated files.
- Do not implement traffic generation or replay.
- Execute the tests and report actual results.

You have approval to implement the two specified files.
```

---

## Task 5 — Handoff Documentation Update (Post `TASK-003`)

- **Task identifier:** `TASK-005`
- **Timestamp:** `2026-12-20T09:19:28+05:30`
- **Purpose:** Update the six living handoff documents in `docs/agent_handoff/` to record `TASK-003` completion without modifying code, tests, or `AGENTS.md`, and without committing.
- **Resulting implementation status:** Completed and committed (`1c5a53e`, follow-up `ARCHITECTURE.md` in `62305da`).

### Original Prompt

```text
Update the persistent project handoff documentation to reflect completion of the PCAP Builder task.

Update:
- PROJECT_STATE.md
- TASK_HISTORY.md
- PROMPT_ARCHIVE.md
- AGENT_RESPONSE_ARCHIVE.md
- KNOWN_ISSUES.md
- NEXT_AGENT_START_HERE.md

Record:

TASK-003: Offline PCAP Builder
Status: IMPLEMENTED

Created:
- src/pcap/builder.py
- tests/test_pcap_builder.py

Reported tests:
- Initial run: 11 passed, 3 failed.
- Final Builder test run: 14 passed, 0 failed.

Record the implemented features:
- Source capture validation.
- Timestamp adjustment using Editcap.
- PCAPNG merging using Mergecap.
- Ground-truth JSON manifest generation.
- SHA-256 integrity checks.
- Transactional overwrite protection.
- Same-filesystem temporary staging.
- Portable manifest paths.
- Output format validation.

Clearly state that the complete test suite has not yet been rerun after this task.

Archive the actual approved PCAP Builder implementation prompt from the conversation if available. Do not invent missing content.

Do not modify application code or tests.
Do not change AGENTS.md.
Do not commit anything.

Report all documentation changes.
```

---

## Task 6 — Record CTU-Normal-20 Timestamp Anomaly

- **Task identifier:** `TASK-006`
- **Timestamp:** `2026-12-20T10:25:07+05:30`
- **Purpose:** Record the `ANOMALOUS_EPOCH_TIMESTAMPS` (`1970-01-01`) anomaly for `data/raw/ctu_normal_https/2017-04-30_win-normal.pcap` in existing corpus docs.
- **Resulting implementation status:** Completed (recorded in `docs/agent_handoff/KNOWN_ISSUES.md`; reported `docs/TRAFFIC_CORPUS.md` and `data/manifests/corpus_sources.yaml` missing at that time).

### Original Prompt

```text
TASK: RECORD CTU NORMAL-20 PCAP TIMESTAMP ANOMALY

Read AGENTS.md and inspect our existing traffic corpus documentation.

We discovered a timestamp anomaly in this downloaded file:

data/raw/ctu_normal_https/2017-04-30_win-normal.pcap

Our inventory module reports:

File size: 282415864 bytes
Packet count: 402724

Embedded capture start:
1970-01-01T00:00:00.000070+00:00

Embedded capture end:
1970-01-01T03:10:42.011831+00:00

Embedded duration:
11442.011761 seconds

SHA-256:
c78a00728f115ab8fc495fd395894c43fd90cb61054eb9ef4f2d024658d5ffc5

The dataset documentation identifies the capture as CTU-Normal-20 from April 30, 2017.

TASK:
1. Locate docs/TRAFFIC_CORPUS.md and data/manifests/corpus_sources.yaml.
2. If they exist, update the relevant CTU-Normal-20 entry.
3. If either file does not exist, report that rather than inventing its contents.
4. Record the timestamp discrepancy and the exact inventory metadata above.
5. Mark the capture timestamp status as ANOMALOUS_EPOCH_TIMESTAMPS.
6. Explain that replay should use relative timestamps for this capture.
7. Preserve the original PCAP unchanged.
8. Do not apply timestamp offsets yet.

Do not modify source code or tests.
Do not merge any PCAP files.
Do not delete or move anything.

Report exactly which documentation files were updated.
```

---

## Task 7 — Static Security Audit of Downloaded Dataset Files

- **Task identifier:** `TASK-007`
- **Timestamp:** `2026-12-20T10:26:17+05:30`
- **Purpose:** Static, read-only audit of all files in `data/raw/`, `data/processed/`, `data/sample_pcaps/`, and staging directories for executables, archives, format mismatches, and ClamAV availability.
- **Resulting implementation status:** Completed (`docs/security/DATASET_ARTIFACT_AUDIT.md` created; dated post-download Friday addendum appended in `TASK-009`).

### Original Prompt (Key Scope Preserved)

```text
TASK: SECURITY AUDIT OF DOWNLOADED DATASET FILES

Inspect every downloaded file in ~/network-threat-detection/ across data/raw/, data/processed/, data/sample_pcaps/, and any dataset staging directories.
Identify Windows/Linux/macOS executables, scripts, archives (and executable members), format/extension mismatches, and encrypted archives.
Perform static inspection (file signatures, SHA-256, safe archive listings without extraction, check clamscan/freshclam/sigtool and DB status).
Classify each candidate (MALICIOUS_DETECTED, SUSPICIOUS_EXECUTABLE, ARCHIVE_CONTAINS_EXECUTABLE, UNVERIFIED, NO_DETECTION, NON_EXECUTABLE_DATA).
Never execute, extract, upload, delete, modify, move, or install anything.
Create only: docs/security/DATASET_ARTIFACT_AUDIT.md
```

*(Note: Long rubric/formatting bullets condensed for archive readability; original full prompt exists in the conversation transcript.)*

---

## Task 8 — Finalize Project Architecture and Traffic Corpus Scope

- **Task identifier:** `TASK-008` (interrupted by quota limit; recovered in `TASK-009`)
- **Timestamp:** `2026-12-20T10:52:22+05:30`
- **Purpose:** Lock in the 4-module detection scope and 3 excluded categories, validate all PCAPs (including CIC-IDS2017 Friday expected size `8839309056` and SHA-256 `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0`) and DGA CSV, create `docs/TRAFFIC_CORPUS.md` and `data/manifests/corpus_sources.yaml`, and update `AGENTS.md` and handoff docs.
- **Resulting implementation status:** Partially completed before quota limit; completed during `TASK-009`.

### Original Prompt (Key Scope Preserved)

```text
TASK: FINALIZE PROJECT ARCHITECTURE AND TRAFFIC CORPUS SCOPE

Part 1 — Final Detection Scope:
- Exactly four modules: DDoS Detection, Botnet C2 Beaconing Detection, DGA Domain Detection, Port Scanning Detection.
- Completely out of scope: DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration.

Part 2 — Approved Detection Approach:
- DDoS: CIC-IDS2017 Friday PCAP + compatible labelled flow dataset if available; statistical flow-window + ML where features match.
- Botnet C2 Beaconing: CTU-13 Scenario 42 (CTU Mixed Capture 1 supplementary); inter-arrival intervals, CV, destination consistency.
- DGA: DGA Domains Dataset CSV (char TF-IDF n-grams + Logistic Regression; entropy supporting); CTU Normal DNS reference; keep CSV training separate from packet-level testing.
- Port Scanning: CIC-IDS2017 Friday PCAP + compatible labelled flow dataset if available; port/host fan-out, unsuccessful conns, optional Random Forest.

Part 3 & 4 — Final Dataset Scope & Validation:
- Validate all acquired PCAPs using inventory module.
- CIC-IDS2017 Friday expected size 8839309056 bytes, expected SHA-256 beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0.
- Verify DGA Domains CSV presence.
- CIC-Bell-DNS-EXF-2021 deferred.
- Preserve CTU-Normal-20 1970 timestamp anomaly; relative timestamps for replay.

Part 5 — Update AGENTS.md, ARCHITECTURE.md, TECHNICAL_DECISIONS.md, PROJECT_STATE.md, TASK_HISTORY.md, PROMPT_ARCHIVE.md, KNOWN_ISSUES.md, NEXT_AGENT_START_HERE.md; create docs/TRAFFIC_CORPUS.md and data/manifests/corpus_sources.yaml.

Part 6 — Prepare next stage: OFFLINE NETWORK TRAFFIC EXTRACTION (Zeek + CICFlowMeter; no separate TLS detection features).

Strict rules: no code/test/requirements changes, no installs, no downloads, no merging, no commits.
```

*(Note: Long rubric bullets condensed for archive readability; original full prompt exists in the conversation transcript.)*

---

## Task 9 — Resume Interrupted Traffic Corpus Acquisition Task

- **Task identifier:** `TASK-009`
- **Timestamp:** `2026-12-20T11:24:34+05:30` (inspection) / `2026-12-20T11:26:27+05:30` (approved edits)
- **Purpose:** Recover interrupted `TASK-008` without discarding local changes or re-running finished validations, update the 6 stale handoff docs, add the dated addendum to `docs/security/DATASET_ARTIFACT_AUDIT.md`, and fix `"exact four"` → `"exactly four"` in `AGENTS.md`.
- **Resulting implementation status:** Completed (awaiting user review before committing).

### Approved Recovery Edit Prompt

```text
Your recovery inspection report is reviewed.

I APPROVE the proposed recovery plan.

Proceed with the following:

1. Update these six handoff documents:
   - docs/agent_handoff/PROJECT_STATE.md
   - docs/agent_handoff/TASK_HISTORY.md
   - docs/agent_handoff/PROMPT_ARCHIVE.md
   - docs/agent_handoff/AGENT_RESPONSE_ARCHIVE.md
   - docs/agent_handoff/KNOWN_ISSUES.md
   - docs/agent_handoff/NEXT_AGENT_START_HERE.md

2. Update docs/security/DATASET_ARTIFACT_AUDIT.md with a dated post-download addendum for CIC-IDS2017 Friday.
   Preserve the original security audit findings as a historical snapshot. Do not rewrite or remove the original findings.
   Record filename Friday-WorkingHours.pcapng, size 8,839,309,056 bytes, SHA-256 beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0, 9,997,874 packets, PCAPNG format, Capinfos successful, TShark successful, is_valid=True.

3. Correct the minor wording typo in AGENTS.md: Change "exact four" to "exactly four". Do not make unrelated changes.

4. Reflect four approved detection modules, three excluded categories, five acquired and validated PCAP files, DGA Domains CSV acquired and verified, CIC-Bell-DNS-EXF-2021 deferred, CTU-Normal-20 timestamp anomaly preserved, CIC-IDS2017 Friday fully verified, Zeek and CICFlowMeter not yet installed.

5. Record next development stage: OFFLINE NETWORK TRAFFIC EXTRACTION (Zeek, CICFlowMeter, connection metadata, DNS events for DGA, flow features for DDoS and port scanning, inspection of actual runtime feature schemas).

6. Optional next full pytest suite remains pending: .venv/bin/python -m pytest -v

Strict rules: preserve uncommitted changes; do not modify src/, tests/, requirements.txt, or datasets; do not download, merge PCAPs, install dependencies, commit, or push.
```

---

## Task 10 — Validate Zeek on CTU Botnet 42 PCAP

- **Task identifier:** `TASK-010` (Zeek validation)
- **Timestamp:** `2026-12-20T12:22:10+05:30`
- **Purpose:** Run the installed Zeek offline (`-r ... LogAscii::use_json=T`) on `data/raw/ctu_botnet42/botnet-capture-20110810-neris.pcap` into `data/processed/zeek/ctu_botnet42_validation/` and validate `conn.log` and `dns.log`.
- **Resulting implementation status:** Completed (`Zeek 8.0.12` at `/opt/zeek/bin/zeek`, exit `0`, `19s`, zero JSON/extraction errors; see `AGENT_RESPONSE_ARCHIVE.md` Response 11).

### Original Prompt (Key Scope Preserved)

```text
Task: Validate Zeek on CTU Botnet 42 PCAP

Input PCAP: data/raw/ctu_botnet42/botnet-capture-20110810-neris.pcap
Output directory: data/processed/zeek/ctu_botnet42_validation/

1. Verify input exists and is readable.
2. Stop if conn.log or dns.log already exist (do not overwrite).
3. Run from output directory: zeek -r ../../../raw/ctu_botnet42/botnet-capture-20110810-neris.pcap LogAscii::use_json=T
4. Validate conn.log and dns.log (non-empty, record count, JSON parsing, missing/null fields, proto distribution, UTC min/max timestamps, DNS unique domains).
5. Check extraction errors and explain warnings.
6. Report generated files and sizes.

Constraints: strictly offline, no installs, no code/config/dataset changes, no extraction pipeline/detectors yet, no commits.
```

*(Note: Long formatting/rubric text condensed; exact full prompt exists in conversation transcript.)*
