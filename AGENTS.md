
# Project Instructions — Network Threat Detection System

## 1. Project Objective

We are developing a passive, AI-powered Network Threat Detection System.

The system analyses controlled PCAP files containing benign and simulated malicious traffic.

It extracts network metadata, identifies suspicious behaviour, generates structured alerts and displays detections through a dashboard.

The system is strictly passive. It does not attack, probe, scan, block or transmit traffic.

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
- Zeek `8.0.12` (`/opt/zeek/bin/zeek`, validated offline)
- CICFlowMeter `0.5.0` (`.venv`, offline `-f` with `TZ=UTC`, validated offline; see `docs/agent_handoff/ENVIRONMENT.md` and `KNOWN_ISSUES.md` for local patch and `requirements.txt` status)

## 3. Technology Architecture

Primary development language: Python.

Core components:
- PCAP management and validation
- Offline PCAP generation using Scapy
- PCAP analysis using Zeek
- Bidirectional flow extraction using CICFlowMeter
- Feature engineering using Pandas and NumPy
- Classical ML using Scikit-learn
- Model persistence using Joblib
- Alert storage using SQLite
- Dashboard using Streamlit and Plotly

Do not introduce React, TypeScript, Node.js or alternative application architectures.

### Final Approved Detection Scope

The prototype implements **exactly four** detection modules:

1. **DDoS Detection**
2. **Botnet C2 Beaconing Detection**
3. **DGA Domain Detection**
4. **Port Scanning Detection**

The following categories are **completely OUT OF SCOPE**:

1. **DNS Tunnelling**
2. **Malware Inside Encrypted Sessions**
3. **Data Exfiltration**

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

PCAP management foundation (`src/pcap/inventory.py` and `src/pcap/builder.py`) is implemented and the initial traffic corpus is acquired and verified (see `docs/TRAFFIC_CORPUS.md` and `data/manifests/corpus_sources.yaml`).

The **next technical stage** is **Offline Network Traffic Extraction**:

1. Zeek (`8.0.12`, `/opt/zeek/bin/zeek`) installation and offline validation — completed (consume only `conn.log` and `dns.log`).
2. CICFlowMeter (`0.5.0`, `.venv`, offline `-f` with `TZ=UTC`) installation and offline validation — completed (local `sniffer.py` patch active; not yet declared in `requirements.txt`).
3. Extraction wrappers, pipeline integration, and runtime feature schema inspection across remaining captures — pending (not implemented yet).

TLS and other unnecessary protocol extraction should not become separate detection features.

Do not implement the extraction modules, replay engine, ML models, detection modules or dashboard until explicitly approved.
