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
.venv/bin/python -m pytest -v
```

## Active Python Dependencies (`requirements.txt`)

Updated during cleanup on `2026-12-21` to include only dependencies required by the active Flask dashboard and pytest suite (`Flask==3.1.3` + 6 transitive deps; `pytest==9.2.0` + 4 transitive deps — 12 pinned packages total).

Legacy packages (`numpy`, `pandas`, `python-dateutil`, `tzdata`, `PyYAML`, `scapy`, `cicflowmeter` + its deps `requests`, `scipy`, etc.) were **removed from `requirements.txt` only** where previously listed; they remain installed untouched inside `.venv` so existing local tooling (including the patched `cicflowmeter==0.5.0`) is undisturbed.

| Package | Version | Role |
| --- | --- | --- |
| `Flask` | `3.1.3` | Web dashboard backend (`src/web/`, `run.py`) |
| `blinker`, `click`, `itsdangerous`, `Jinja2`, `MarkupSafe`, `Werkzeug` | `1.9.0`, `8.5.1`, `2.2.0`, `3.1.6`, `3.0.4`, `3.1.9` | Flask runtime dependencies |
| `pytest` | `9.2.0` | Automated testing |
| `iniconfig`, `packaging`, `pluggy`, `Pygments` | `2.3.1`, `26.4`, `1.7.0`, `2.21.0` | pytest dependencies |

### Launch Command

`.venv/bin/python run.py` (serves `http://127.0.0.1:5000` locally on loopback only).

### Measured Replay Throughput Benchmarks (`2026-12-20`)

Hardware reported by `tshark --version`: `AMD Ryzen 7 7435HS (with SSE4.2)`, `5889 MB` RAM, Parrot OS (`Linux 7.2.11+parrot7.1-amd64`), Python `3.13.5`.

| Dataset | Mode | Events (`conn` + `dns`) | Active Processing Time | Measured Rate |
| --- | --- | ---: | ---: | ---: |
| `ctu_normal_dns/2015-03-24_capture1-only-dns.pcap` | Fresh Zeek extraction (`zeek_runner.py`) | `4,825` (`1,796` + `3,029`) | `1.807s` (Zeek offline extraction) | — |
| `ctu_normal_dns/2015-03-24_capture1-only-dns.pcap` | Event replay (unthrottled, `chunk_size=250`) | `4,825` | `0.179s` | **`26,924.5 events/sec`** |
| `ctu_botnet42/botnet-capture-20110810-neris.pcap` | Event replay (unthrottled, `chunk_size=250`) | `91,117` (`31,736` + `59,381`) | `2.704s` | **`33,700.9 events/sec`** |

*Realistic prototype throughput target (event replay stage, cached Zeek logs, single-threaded Python): **≥ 15,000 events/sec** on comparable VM hardware.*

### Optional / Legacy Tool (Not Required in Primary Workflow)

- **`cicflowmeter==0.5.0`** (verified via `.venv/bin/python -m pip show cicflowmeter`; declares requirements `numpy`, `requests`, `scapy`, `scipy`). Left untouched in `.venv` along with its local `sniffer.py` patch (`sniffer.py.bak`), but **no longer required** by the primary Zeek-based application workflow.

## External CLI Tools

Verified as of `2026-12-20`:

| Tool | Status | Path | Version |
| --- | --- | --- | --- |
| `tshark` | Available | `/usr/bin/tshark` | `4.4.19` (Wireshark) |
| `mergecap` | Available | `/usr/bin/mergecap` | `4.4.19` (Wireshark) |
| `editcap` | Available | `/usr/bin/editcap` | `4.4.19` (Wireshark) |
| `capinfos` | Available | `/usr/bin/capinfos` | `4.4.19` (Wireshark) |
| `zeek` | **Available & Validated** | `/opt/zeek/bin/zeek` | `8.0.12` |
| `cicflowmeter` | **Available & Validated** (`.venv`) | `.venv/bin/cicflowmeter` (offline `-f` with `TZ=UTC`) | `0.5.0` |

**PATH & sandbox caveat:** Default non-login shell `PATH` resolution for `zeek` is inconsistent (`which zeek` returned empty); invoking the absolute path `/opt/zeek/bin/zeek` works reliably. Inside restricted sandbox views, `/opt` may be unmounted/invisible.

## Installation Commands

- **Original APT / system installation commands for Wireshark CLI tools:** Not recorded in accessible conversation history (tools were already installed before the first inspection).
- **Original `pip install` command(s) used to populate `.venv`:** Not recorded in accessible conversation history (do not invent them).
- **Zeek (`8.0.12`) and `cicflowmeter==0.5.0` installation commands:** Installed outside this documentation session; exact installation commands are not recorded here (do not invent them). Both tools are now validated offline — see [`TASK_HISTORY.md`](TASK_HISTORY.md) for results.
