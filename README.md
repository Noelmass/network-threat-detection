# Network Threat Detection System

**Passive, offline network-threat analysis for PCAP/PCAPNG captures.**

A Python + Zeek + Flask prototype that extracts network metadata from saved packet captures, replays the resulting events chronologically through six explainable heuristic detectors, and presents progress and security alerts in a browser dashboard.

> **Project status:** Hackathon / research prototype. This is not a production IDS, an automated response system, or a machine-learning model.

## Contents

- [Overview](#overview)
- [Features](#features)
- [Detection modules](#detection-modules)
- [How it works](#how-it-works)
- [Technology stack](#technology-stack)
- [Installation on WSL 2 (Ubuntu)](#installation-on-wsl-2-ubuntu)
- [Dataset setup](#dataset-setup)
- [Run the dashboard](#run-the-dashboard)
- [Dashboard and API](#dashboard-and-api)
- [Run the tests](#run-the-tests)
- [Project structure](#project-structure)
- [Known limitations](#known-limitations)
- [Security and responsible use](#security-and-responsible-use)
- [Acknowledgements and licensing](#acknowledgements-and-licensing)

## Overview

The system analyzes **saved network captures**. Zeek processes each selected PCAP/PCAPNG file in offline read mode and produces JSON logs. The application consumes only these Zeek log types:

- `conn.log` — connection and flow metadata
- `dns.log` — DNS query metadata
- `ssl.log` — TLS/SSL handshake metadata
- `quic.log` — QUIC metadata

Events from the available logs are merged in timestamp order and passed incrementally to the detection engine. Alerts include a threat category, severity, heuristic score, timestamp, flow/IP context, evidence, and a rule identifier.

The prototype is designed around **unidirectional or incomplete traffic visibility**. When the capture does not provide enough information to establish traffic direction or reverse-direction byte counts, the relevant detector treats that information as unknown rather than inventing a value.

## Features

- Offline analysis of `.pcap` and `.pcapng` files.
- Zeek-based extraction of connection, DNS, TLS, and QUIC metadata.
- Six rule/heuristic detection modules.
- Chronological, incremental event replay using bounded chunks.
- Replay progress, event counts, processing throughput, and extraction status.
- Start/stop controls and configurable demo replay pacing.
- Alert filtering by threat category and severity.
- Alert evidence and metadata for analyst review.
- Reuse of complete Zeek extraction caches, with a manifest to detect incomplete or stale caches.
- Flask dashboard with a lightweight HTML/CSS/JavaScript frontend.

## Detection modules

| Detector | Input | What it looks for | Important qualification |
|---|---|---|---|
| **DDoS** | `conn.log` | High-rate connection, packet, and byte activity toward a destination over a time window, including source diversity and unsuccessful connections. | A volume pattern is an indicator, not proof of a denial-of-service attack. |
| **Botnet C2 Beaconing** | `conn.log` | Repeated connections with regular inter-arrival intervals for a source/destination/service tuple. | Legitimate services such as health checks, NTP, or UPnP can also be periodic. |
| **DGA Domain** | `dns.log` | Suspicious DNS names using lexical features such as length, entropy, digit ratio, vowel ratio, and consonant runs. | This is a heuristic; no machine-learning classifier is trained by the application. DNS tunnelling is out of scope. |
| **Port Scanning** | `conn.log` | A source spreading connections across many destination ports or destination hosts, including unsuccessful connection patterns. | This identifies scan-like patterns in a saved capture; the application does not perform scans. |
| **Encrypted Session Anomaly** | `ssl.log`, `quic.log` | TLS/SSL versions, weak cipher/curve metadata, and selected QUIC metadata; optional JA3/JA4 fields are used only when present. | Metadata only. The application does not decrypt encrypted payloads, and an anomaly does not establish that a session contains malware. |
| **Data Exfiltration Anomaly** | `conn.log` | High-volume transfers and flow-volume asymmetry across observed connections. | It is a surface-level anomaly heuristic, not confirmation of data theft. Outbound direction is asserted only when direction metadata or configured internal-network context establishes it. |

### Alert scores

Each alert has a heuristic score from **0 to 100**. The dashboard maps it to a severity as follows:

- **LOW:** 0–49
- **MEDIUM:** 50–74
- **HIGH:** 75–100

These values are **not calibrated probabilities**, model confidence, or a measured false-positive rate. Interpret each score together with the detector evidence and the original capture context.

## How it works

```text
Saved PCAP / PCAPNG
        |
        v
Zeek offline extraction (`-r`)
        |
        v
Approved JSON logs: conn / dns / ssl / quic
        |
        v
Chronological, incremental event stream
        |
        v
Detection engine (six heuristic detectors)
        |
        v
Structured alerts + replay metrics
        |
        v
Flask REST API and browser dashboard
```

Zeek extraction runs the first time a capture is analyzed unless a complete cache is available. Extracted logs are stored under `data/processed/zeek/`. A cache manifest records which approved logs were present and the source capture size; incomplete or stale caches are not silently treated as complete.

## Technology stack

- **Python 3.10+** (the development environment for this repository used Python 3.13)
- **Zeek 8.0 LTS** for offline packet-capture analysis (the project environment was verified with Zeek 8.0.12)
- **Flask 3.1** for the web server and JSON API
- **HTML, CSS, and vanilla JavaScript** for the dashboard
- **pytest** for automated tests

The primary application workflow does not require CICFlowMeter, a database, a trained ML model, Node.js, or a frontend build step.

## Installation on WSL 2 (Ubuntu)

The following setup targets **WSL 2 with Ubuntu 24.04**. Keep the repository inside the WSL Linux filesystem (for example, `~/network-threat-detection`) rather than under `/mnt/c` for a smoother Linux development workflow.

### 1. Install WSL 2 and Ubuntu

If WSL is not installed, run this from an elevated Windows PowerShell terminal:

```powershell
wsl --install -d Ubuntu-24.04
```

Restart Windows if prompted, open Ubuntu, and complete the first-time Linux username/password setup. If WSL is already installed, confirm that the Ubuntu distribution is using WSL 2:

```powershell
wsl --list --verbose
```

### 2. Install system dependencies

Run these commands inside the Ubuntu (WSL) terminal:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl ca-certificates gnupg
```

### 3. Install Zeek

The application requires the **Zeek executable** at runtime. The Python requirements file does not install Zeek.

For Ubuntu 24.04, add the official Zeek Open Build Service repository and install the Zeek 8.0 package line. This matches the Zeek 8.0.12 environment used while developing and testing this project:

```bash
echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | \
  sudo tee /etc/apt/sources.list.d/security:zeek.list

curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | \
  gpg --dearmor | \
  sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null

sudo apt update
sudo apt install -y zeek-8.0
```

Add the standard Zeek binary directory to your shell `PATH` and verify the installation:

```bash
echo 'export PATH="/opt/zeek/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
zeek --version
```

The project also checks common Zeek installation locations, including `/opt/zeek/bin/zeek`, `/usr/local/zeek/bin/zeek`, and `/usr/bin/zeek`. If you are using a different Ubuntu release, select the matching Ubuntu repository path from the [official Zeek installation instructions](https://docs.zeek.org/en/current/install.html) instead of copying the `xUbuntu_24.04` URL unchanged.

### 4. Clone the repository

The repository is private, so your GitHub account must have access and be authenticated before cloning:

```bash
git clone https://github.com/Noelmass/network-threat-detection.git
cd network-threat-detection
```

### 5. Create the Python virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The virtual environment should be activated whenever you run the dashboard or tests. Do not install the Python dependencies globally.

### 6. Verify the dependencies

```bash
python --version
zeek --version
python -m pytest -v
```

The repository's test suite should complete successfully before you begin using the application. If Zeek is installed but is not found, verify that `/opt/zeek/bin/zeek` exists and that it is on `PATH`.

## Dataset setup

The dashboard recursively discovers files with `.pcap` and `.pcapng` extensions under `data/raw/`. Keep each capture in a dataset subdirectory, for example:

```text
data/
└── raw/
    ├── ctu_botnet42/
    │   └── botnet-capture-20110810-neris.pcap
    ├── ctu_normal_dns/
    │   └── 2015-03-24_capture1-only-dns.pcap
    └── my_capture/
        └── example.pcapng
```

The current Git repository tracks the two small starter captures shown above. Additional captures used in local development are ignored by Git through `.gitignore` and are **not automatically downloaded by cloning the repository**. Obtain and use only captures you are authorized to analyze, then copy them into a subdirectory under `data/raw/`.

For example, to add a capture from a file already available in WSL:

```bash
mkdir -p data/raw/my_capture
cp /path/to/your-capture.pcapng data/raw/my_capture/
```

No manual dataset registration or code change is required for a valid `.pcap`/`.pcapng` placed under `data/raw/`. Refresh the dashboard page after adding a capture. The file is detected recursively and appears in the dataset selector.

> **Storage note:** Large captures can require substantial disk space and processing time. Zeek JSON logs are written separately under `data/processed/zeek/` and can also consume significant storage. Both raw captures and processed data are excluded from normal Git tracking by `.gitignore` (the two starter captures are already tracked in the repository).

## Run the dashboard

From the repository root, with `.venv` activated:

```bash
python run.py
```

Open the dashboard in a browser:

```text
http://127.0.0.1:5000
```

When running inside WSL 2, Windows can normally access the WSL-hosted application at the same `http://127.0.0.1:5000` address using WSL localhost forwarding.

### Optional host and port configuration

`run.py` supports `DASHBOARD_HOST` and `DASHBOARD_PORT` environment variables. By default, the app binds to `127.0.0.1` on port `5000`:

```bash
DASHBOARD_PORT=5001 python run.py
```

To listen on all interfaces (for example, when localhost forwarding is unavailable):

```bash
DASHBOARD_HOST=0.0.0.0 python run.py
```

Use `0.0.0.0` only on a trusted network and apply appropriate firewall rules. Do not expose Flask's built-in development server directly to the public internet.

Press **Ctrl+C** in the terminal to stop the server.

## Dashboard and API

### Using the dashboard

1. Select a capture from the **Dataset PCAP** dropdown.
2. Choose **Demo** pacing or **Fast** (unthrottled) replay.
3. Select **Start Replay**. If a complete Zeek cache does not exist, offline Zeek extraction runs first.
4. Watch the extraction/replay status, event progress, event-type counts, alert totals, severity counts, and throughput.
5. Filter alerts by threat category or severity and inspect the alert evidence/details.
6. Use **Stop Replay** to stop an active extraction or replay.

The dashboard prefers the CTU Botnet 42 capture as its initial selection when that capture is available. The first replay of a capture may take longer because Zeek must extract its metadata. Later runs can reuse a valid cache.

### HTTP API

The Flask application exposes these local endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Serve the dashboard. |
| `GET` | `/api/pcaps` | List available captures under `data/raw/`. |
| `GET` | `/api/status` | Get current extraction/replay status and counters. |
| `GET` | `/api/alerts` | Retrieve alerts; supports `threat_class` and `severity` query filters. |
| `POST` | `/api/replay/start` | Start replay for a selected `pcap_id`. |
| `POST` | `/api/replay/stop` | Stop the active replay. |

Example start request:

```bash
curl -X POST http://127.0.0.1:5000/api/replay/start \
  -H 'Content-Type: application/json' \
  -d '{"pcap_id":"ctu_botnet42/botnet-capture-20110810-neris.pcap","pace_ms":120,"reuse_cached":true}'
```

Example alert query:

```bash
curl 'http://127.0.0.1:5000/api/alerts?threat_class=DDoS&severity=HIGH'
```

## Run the tests

Activate the virtual environment and run pytest through the active Python interpreter:

```bash
source .venv/bin/activate
python -m pytest -v
```

Using `python -m pytest` ensures the project root is available for imports such as `from src...` in environments where invoking the standalone `pytest` executable may not set the import path as expected.

The tests cover detector logic, six-detector event routing, Zeek extraction and cache validation, event ordering, replay behavior, and Flask routes/API behavior.

## Project structure

```text
network-threat-detection/
├── run.py                         # Application entry point
├── requirements.txt               # Python dependencies
├── AGENTS.md                       # Project scope and development constraints
├── data/
│   ├── raw/                        # Input PCAP/PCAPNG captures (mostly local-only)
│   ├── processed/                  # Generated Zeek logs and cache manifests
│   └── manifests/                  # Dataset/source metadata
├── docs/                           # Dataset and project documentation
├── src/
│   ├── ingestion/
│   │   └── zeek_runner.py          # Offline Zeek extraction and JSON event reader
│   ├── processing/
│   │   └── replay.py               # Capture discovery and incremental replay manager
│   ├── detection/
│   │   ├── ddos.py
│   │   ├── beaconing.py
│   │   ├── dga.py
│   │   ├── port_scan.py
│   │   ├── encrypted_session.py
│   │   ├── exfiltration.py
│   │   ├── engine.py               # Routes events to detectors
│   │   └── models.py               # Shared alert model and severity mapping
│   └── web/
│       ├── app.py                  # Flask app factory
│       ├── routes.py               # Dashboard and REST endpoints
│       ├── templates/              # Dashboard HTML
│       └── static/                 # Dashboard CSS and JavaScript
└── tests/                          # pytest test suite
```

## Known limitations

- **Offline only:** no live interface capture, packet injection, active scanning, blocking, or automated response.
- **Heuristic detections:** thresholds and scores are rule-based. False positives and false negatives are expected; the scores are not calibrated probabilities.
- **No payload inspection/decryption:** encrypted-session analysis uses Zeek TLS/QUIC metadata only.
- **Limited visibility:** one-direction captures and missing reverse-flow fields can reduce confidence or prevent direction attribution.
- **Exfiltration is not confirmed:** the module flags flow-volume anomalies; it cannot determine from metadata alone that data was stolen.
- **Beaconing is not proof of C2:** legitimate periodic application traffic can resemble beaconing.
- **DGA is not definitive:** unusual-looking domain strings can be benign, and DNS tunnelling detection is not implemented.
- **Capture-dependent results:** a detector may correctly produce no alerts when the selected capture does not contain its target behavior.
- **Prototype deployment:** Flask's built-in development server is intended for local demonstrations, not production hosting.

## Security and responsible use

- Analyze only packet captures you own or are explicitly authorized to inspect.
- Treat PCAP/PCAPNG files and extracted logs as potentially sensitive; they may contain internal IP addresses, hostnames, DNS queries, and other network metadata.
- Keep original captures unchanged and store generated logs separately.
- Do not expose the development dashboard to untrusted networks.
- This application is passive and intended for defensive analysis of saved captures.

## Acknowledgements and licensing

This project uses [Zeek](https://zeek.org/) for offline network traffic analysis and [Flask](https://flask.palletsprojects.com/) for the web application.

No `LICENSE` file was present in the repository when this README was prepared. Add a license file if you intend to grant others explicit reuse, modification, or redistribution permissions.
