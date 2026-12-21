
# Project Instructions — Network Threat Detection System

## 1. Project Objective

We are developing a passive hackathon prototype for **AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**.

The system reads saved PCAP/PCAPNG files offline using Zeek (`conn.log`, `dns.log`, `ssl.log`, and `quic.log` only), replays extracted events incrementally through six explainable rule/heuristic detectors, generates structured alerts with heuristic confidence scores and evidence, and displays live replay progress and detections in a browser-based Flask dashboard.

The system is strictly passive and read-only. It has no return path and does not attack, probe, scan, block, decrypt payloads, or transmit traffic.

## 2. Development Environment

- Operating System: Parrot OS
- Virtualisation: VMware
- Python: 3.13
- Python environment: Existing .venv directory
- Package manager: APT
- Version control: Git and GitHub

Available tools:
- Scapy
- TShark
- Mergecap
- Editcap
- Capinfos
- Zeek `8.0.12` (`/opt/zeek/bin/zeek`, primary offline extraction engine; consumes only `conn.log` and `dns.log`)
- Flask `3.1.3` (`.venv`, web dashboard backend)
- CICFlowMeter `0.5.0` (`.venv`, **no longer required** in the primary workflow; leave existing installation and local `sniffer.py` patch untouched)

## 3. Technology Architecture

Primary development language: Python.

Core components:
- Offline PCAP analysis using Zeek (`src/ingestion/zeek_runner.py`; consumes only `conn.log`, `dns.log`, `ssl.log`, and `quic.log`)
- Incremental chronological event replay (`src/processing/replay.py`)
- Six rule/heuristic threat detection modules (`src/detection/`: DDoS, Botnet C2 Beaconing, DGA Domain, Port Scanning, Encrypted Session Anomaly, Data Exfiltration Anomaly)
- Flask web backend + HTML/CSS/vanilla JS dashboard (`src/web/`, launched via `run.py`)

Do not train custom ML models or add databases, authentication, React, TypeScript, Node.js, frontend build systems, or deployment infrastructure without explicit approval.

### Final Approved Detection Scope

The prototype implements **six** approved detection modules:

1. **DDoS Detection**
2. **Botnet C2 Beaconing Detection**
3. **DGA Domain Detection**
4. **Port Scanning Detection**
5. **Encrypted Session Anomaly Detection** (metadata-based TLS/QUIC analysis only; no payload decryption; does not confirm malware)
6. **Data Exfiltration Anomaly Detection** (flow-volume asymmetry on `conn.log`; missing reverse-direction bytes are treated as unknown, and outbound direction is never assumed without `local_orig`/`local_resp` or configured internal CIDRs)

The following category remains **OUT OF SCOPE**:

1. **DNS Tunnelling**

Do not implement excluded categories, placeholder modules, experimental detectors, ML models, or dashboard entries for them, and do not reintroduce them silently.

CIC-Bell-DNS-EXF-2021 is **deferred** — do not download or use it. Do not acquire further datasets without explicit user approval.

## 4. Strict Development Boundaries

- Never redesign the project architecture without explicit approval.
- Never implement functionality outside the current task.
- Never create unrelated files or modules.
- Never delete, rename or overwrite existing files without approval.
- Never replace Python modules with JavaScript implementations.
- Never remove requirements.txt.
- Never install unnecessary dependencies.
- Never change system-wide configurations without approval.

If existing React, TypeScript or Node.js files are present, report them. Do not automatically delete or modify them.

## 5. Python Environment Rules

- Use the existing .venv environment.
- Run Python using .venv/bin/python.
- Install dependencies using .venv/bin/python -m pip.
- Never use sudo pip.
- Never use --break-system-packages.
- Do not install packages globally.
- Update requirements.txt only when dependencies are intentionally added or removed.
- Never delete or recreate .venv without explicit approval.

## 6. Network and PCAP Safety

All PCAP creation and processing must be offline.

Permitted:
- Reading PCAP and PCAPNG files.
- Creating synthetic packet files using Scapy.
- Writing packets to capture files using wrpcap().
- Processing captures using TShark, Zeek and CICFlowMeter.
- Combining capture files using Mergecap.
- Adjusting timestamps using Editcap.

Prohibited:
- Live packet capture or interface sniffing.
- Opening network sockets.
- Scapy send(), sendp() or live sniff() functionality.
- tcpreplay or packet injection.
- Active network scanning.
- Payload decryption.
- Transmission of packets onto any network.

## 7. Dataset and Ground-Truth Rules

- Preserve original source PCAP files.
- Keep processed files separate from raw files.
- Maintain a separate scenario manifest for expected labels.
- Never provide ground-truth labels to the detection models as input features.
- Never invent dataset labels, columns or model evaluation metrics.
- Keep large PCAP datasets and trained model binaries out of Git unless explicitly approved.

## 8. Coding Standards

- Use Python type hints.
- Use pathlib for filesystem operations.
- Use clear function and variable names.
- Include appropriate exception handling.
- Use subprocess with shell=False.
- Apply command timeouts where appropriate.
- Avoid monolithic scripts.
- Prefer small, reusable modules.
- Include pytest tests for implemented functionality.

## 9. Development Workflow

For every task:

1. Inspect the existing project before modifying anything.
2. Explain the proposed implementation.
3. List the exact files to be created or modified.
4. Identify required dependencies.
5. Wait for explicit user approval.
6. Implement only the approved task.
7. Run relevant tests.
8. Report actual test results and any failures.
9. Explain how to execute the implementation.

Never claim that code or tests work unless they have actually been executed.

## 10. Current Development Stage

The restructured **Flask + Zeek Offline PCAP Replay** hackathon prototype is implemented and runnable via `.venv/bin/python run.py`:

- `src/ingestion/zeek_runner.py` — offline Zeek runner (`conn.log`, `dns.log`, `ssl.log`, and `quic.log` only), `SUPPORTED_EXTENSIONS`, and chronological streaming event iterator.
- `src/detection/` — standardized `Alert` schema (`models.py`) + six rule/heuristic detectors (`ddos.py`, `beaconing.py`, `dga.py`, `port_scan.py`, `encrypted_session.py`, `exfiltration.py`) + `engine.py`.
- `src/processing/replay.py` — incremental chunked replay manager with allow-listed PCAP selection, stop support, cached-log transparency, and measured throughput.
- `src/web/` & `run.py` — Flask backend + dark HTML/CSS/vanilla JS dashboard.

The earlier standalone `src/pcap/` utility modules (`inventory.py`, `builder.py`, `__init__.py`) and their tests (`tests/test_pcap_inventory.py`, `tests/test_pcap_builder.py`) have been removed. No custom ML training, CICFlowMeter runtime dependency, database, or excluded detection categories are part of the active application.
