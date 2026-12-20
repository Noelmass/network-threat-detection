# Development Environment

All values below reflect observations verified during the read-only inspection on `2026-12-20` unless explicitly marked as provided by `AGENTS.md` or unavailable.

## Operating System & Virtualization

- **OS (per `AGENTS.md` and `tshark --version`):** Parrot OS — kernel reported by `tshark --version`: `Linux 7.2.11+parrot7.1-amd64`
- **Virtualization (per `AGENTS.md` / project context):** VMware Workstation
- **CPU / Memory reported by `tshark --version`:** `AMD Ryzen 7 7435HS (with SSE4.2)`, `5889 MB` physical memory
- **Package manager:** `APT`
- **Version control:** Git and GitHub (`origin` remote: `https://github.com/Noelmass/network-threat-detection`)
- **Workspace path:** `/home/noel/network-threat-detection`

## Python Virtual Environment (`.venv`)

- **Location:** `/home/noel/network-threat-detection/.venv` (Git-ignored in `.gitignore`)
- **Python version inside `.venv`:** `Python 3.13.5`
- **Base executable:** `/usr/bin/python3.13`
- **Isolation (`pyvenv.cfg`):** `include-system-site-packages = false`
- **Original venv creation command recorded in `.venv/pyvenv.cfg`:** `/usr/bin/python3 -m venv /home/noel/network-threat-detection/.venv`
- **Dependency consistency check:** `.venv/bin/python -m pip check` → `No broken requirements found.`

### Activation and Invocation Commands

Standard rules from `AGENTS.md` Section 5:
- Prefer running Python directly as `.venv/bin/python`
- Install packages only via `.venv/bin/python -m pip install <package>`
- **Never** use `sudo pip`, `--break-system-packages`, or global installs
- **Never** delete or recreate `.venv` without explicit approval

Optional shell activation (bash):
```bash
source .venv/bin/activate
```

Direct execution without activation:
```bash
.venv/bin/python --version
.venv/bin/python -m pytest -v tests/test_pcap_inventory.py
```

## Installed Python Dependencies (`.venv`)

Verified via `.venv/bin/python -m pip list` on `2026-12-20`. All packages except `pip` itself match [`../../requirements.txt`](../../requirements.txt) exactly.

| Package | Version | Role |
| --- | --- | --- |
| `scapy` | `2.8.0` | Offline synthetic PCAP/PCAPNG generation (`wrpcap`, `wrpcapng`) |
| `pandas` | `3.1.2` | Dataframes / future feature engineering |
| `numpy` | `2.5.5` | Numerical operations |
| `PyYAML` | `6.0.5` | YAML configs / manifests |
| `pytest` | `9.2.0` | Automated testing |
| `pip` | `26.3.1` | Installer inside `.venv` (not listed in `requirements.txt`) |
| `iniconfig` | `2.3.1` | Transitive dependency (`pytest`) |
| `packaging` | `26.4` | Transitive dependency |
| `pluggy` | `1.7.0` | Transitive dependency (`pytest`) |
| `Pygments` | `2.21.0` | Transitive dependency (`pytest`) |
| `python-dateutil` | `4.0.0` | Transitive dependency (`pandas`) |
| `tzdata` | `2026.6` | Transitive dependency (`pandas`) |

### Not Yet Installed (Planned Python Dependencies)

- `scikit-learn` (classical ML)
- `joblib` (model persistence)
- `streamlit` (dashboard)
- `plotly` (visualizations)
- Note: `sqlite3` is included in Python's standard library.

## External CLI Tools

Verified on `2026-12-20`:

| Tool | Status | Path | Version |
| --- | --- | --- | --- |
| `tshark` | Available | `/usr/bin/tshark` | `4.4.19` (Wireshark) |
| `mergecap` | Available | `/usr/bin/mergecap` | `4.4.19` (Wireshark) |
| `editcap` | Available | `/usr/bin/editcap` | `4.4.19` (Wireshark) |
| `capinfos` | Available | `/usr/bin/capinfos` | `4.4.19` (Wireshark) |
| `zeek` | **Not found on `PATH`** | — | — |
| `cicflowmeter` | **Not found on `PATH`** | — | — |

**Observation caveat:** During the sandboxed inspection on `2026-12-20`, `ls -la /opt` returned `No such file or directory`. If Zeek or CICFlowMeter are later installed under `/opt`, ensure their bin paths are checked outside the sandbox or added to `PATH`.

## Installation Commands

- **Original APT / system installation commands for Wireshark CLI tools:** Not recorded in accessible conversation history (tools were already installed before the first inspection).
- **Original `pip install` command(s) used to populate `.venv`:** Not recorded in accessible conversation history (do not invent them).
- **Zeek and CICFlowMeter installation:** **Not yet performed**; installation commands have not been executed or verified in this environment.
