# Known Issues, Missing Dependencies, and Risks

**Last updated:** `2026-12-20`

## Unresolved Errors
- **None currently reported** in existing code (`tests/test_pcap_inventory.py` reported 16/16 passed in `TASK-002`; `tests/test_pcap_builder.py` reported 14/14 passed in the final `TASK-003` run after fixing 3 test assertions).
- **Complete test suite not yet rerun:** `tests/test_pcap_inventory.py` and `tests/test_pcap_builder.py` have not yet been executed together after `TASK-003`.

## Missing Dependencies

### External CLI Tools (Required for Future Stages)
- **`zeek`:** Not found on `PATH` during inspection (`exit code 127`). Required before offline Zeek log extraction can be implemented.
- **`cicflowmeter`:** Not found on `PATH` during inspection (`exit code 127`). Required before bidirectional flow extraction can be implemented. Note: whether the Python package or Java implementation will be used has not yet been decided.
- **`clamscan` / `freshclam` / `sigtool` (optional AV scanning):** Not found on `PATH` during the `2026-12-20` security audit; ClamAV signature database status is unknown, so no antivirus scan has been executed on downloaded dataset files.
- **Sandbox visibility note:** `ls -la /opt` returned `No such file or directory` inside the sandbox view on `2026-12-20`. If Zeek or CICFlowMeter are later installed in `/opt`, verify visibility/PATH explicitly.

### Python Packages (Required for Future Stages — Not Needed Yet)
- `scikit-learn` (ML models)
- `joblib` (model persistence)
- `streamlit` (dashboard)
- `plotly` (dashboard charts)
- *(SQLite uses Python's standard library `sqlite3`.)*

## Compatibility Concerns
- **Very recent package major versions in `.venv`:**
  - `pandas==3.1.2`
  - `numpy==2.5.5`
  - `scapy==2.8.0`
  - `python-dateutil==4.0.0`
  - No conflicts currently exist (`pip check` passed), but adding `scikit-learn`, `streamlit`, `plotly`, or a Python `cicflowmeter` package later may trigger dependency constraints or API changes (especially `pandas 3.x` and `numpy 2.x`). Check compatibility before upgrading or pinning.
- **Scapy route warnings on offline packet construction:** Constructing synthetic `IP()` packets with Scapy in tests emits harmless `WARNING: No route found for IPv4 destination ...` messages (expected inside an offline environment).
- **Negative `editcap -t` offset handling (verified in tests):** Positive (`+50.5`) and negative (`-10.0`) relative offsets were verified with real installed `editcap` + `mergecap` in `test_timestamp_offset_positive_and_negative` (`tests/test_pcap_builder.py`).
- **VM memory ceiling:** `tshark --version` reported `5889 MB` physical memory inside the VM. Very large PCAPs, Pandas DataFrames, or ML training jobs will need memory-conscious processing (chunking/streaming).

## Architectural & Security Risks to Watch
- **Ground-truth leakage risk:** Scenario manifests (`scenario_name`, `expected_category`) will sit alongside processed captures. Future normalization/feature-engineering code must strictly exclude manifest label fields from ML model inputs.
- **Source capture overwrite risk:** Builder implementations must block `output_path` or `manifest_path` from matching any source path even when `overwrite=True`.
- **No `src/__init__.py`:** `src/` relies on Python 3.13 implicit namespace packages (`from src.pcap import ...`). Works with `.venv/bin/python -m pytest`, though invoking bare `pytest` or tools without the repo root on `sys.path` could fail imports if not run via `.venv/bin/python -m pytest`.
- **Duplicate/private subprocess helper:** Because `inventory.py` keeps `_run_command` private and was kept untouched, `builder.py` has its own small `_run_command` helper. Later refactoring can extract a shared helper if more CLI wrappers (Zeek, CICFlowMeter) are added, subject to explicit approval.

## Dataset & Capture Anomalies

### CTU-Normal-20 — `ANOMALOUS_EPOCH_TIMESTAMPS`
- **File:** `data/raw/ctu_normal_https/2017-04-30_win-normal.pcap` (preserved unchanged; no timestamp offsets applied).
- **Timestamp status:** `ANOMALOUS_EPOCH_TIMESTAMPS`
- **Discrepancy:** Dataset documentation (`data/raw/ctu_normal_https/SOURCE_README.md`) identifies the capture start as `2017/04/30 15:06:11 CEST` (April 30, 2017), whereas the embedded packet timestamps reported by the inventory module start near the Unix epoch (`1970-01-01`).
- **Reported inventory metadata** *(verified again on `2026-12-20` via `src.pcap.inventory.validate_pcap` — `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`)*:
  - File size: `282415864` bytes
  - Packet count: `402724`
  - Embedded capture start: `1970-01-01T00:00:00.000070+00:00`
  - Embedded capture end: `1970-01-01T03:10:42.011831+00:00`
  - Embedded duration: `11442.011761` seconds
  - SHA-256: `c78a00728f115ab8fc495fd395894c43fd90cb61054eb9ef4f2d024658d5ffc5`
- **Handling & replay guidance:**
  - Preserve the original source PCAP file unchanged (`data/raw/ctu_normal_https/2017-04-30_win-normal.pcap`).
  - Do **not** apply timestamp offsets yet.
  - Do **not** merge with other captures using its raw absolute timestamps.
  - Future offline event replay should use **relative timestamps** (elapsed offset from capture start) for this capture rather than assuming absolute wall-clock `1970-01-01` timestamps reflect the real capture date.
- **Corpus documentation status:** This anomaly is now also recorded in [`docs/TRAFFIC_CORPUS.md`](../TRAFFIC_CORPUS.md) and [`data/manifests/corpus_sources.yaml`](../../data/manifests/corpus_sources.yaml).

### CIC-IDS2017 Friday — Resolved Download & Audit Snapshot Note
- During the `~10:26 +05:30` static security audit (`docs/security/DATASET_ARTIFACT_AUDIT.md`), `Friday-WorkingHours.pcap` was actively downloading and flagged `UNVERIFIED` with a `.pcap`/PCAPNG extension mismatch.
- The download subsequently completed as `data/raw/cic_ids2017/Friday-WorkingHours.pcapng` (`8,839,309,056` bytes, SHA-256 `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0`, `9,997,874` packets, `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`). A dated post-download addendum preserves the original audit snapshot without rewriting it.
- **Remaining dataset gap:** Raw `Friday-WorkingHours.pcapng` does **not** contain embedded ground-truth labels; a compatible labelled flow CSV dataset has not yet been acquired.

### CTU-13 Scenario 42 & CTU Mixed Capture 1 — Empirical Verification Pending
- Both captures are valid PCAPs, but periodic beaconing behaviour in `CTU-13 Scenario 42` has **not yet been empirically verified** (required before claiming detector validation).
- `CTU Mixed Capture 1` `SOURCE_README.md` notes UPnP traffic with strongly periodic behaviour was retained — expect this as an important false-positive test case during beaconing evaluation.

## Incomplete Features / Pending Work
- **Complete test suite run after `TASK-003`:** Needs to be executed (`.venv/bin/python -m pytest -v`).
- **Package re-exports:** `src/pcap/__init__.py` currently exports only `inventory.py` symbols (not `builder.py` symbols) because `TASK-003` restricted edits to the two new builder files.
- **Missing directories:** `data/raw/` (populated), `data/processed/` (empty), `data/sample_pcaps/` (empty), and `data/manifests/` (`corpus_sources.yaml`) now exist; `models/` and `logs/` do not exist yet.
- **Real sample capture validation for `builder.py`:** `inventory.py` has now validated all 5 acquired real PCAP/PCAPNG captures; `builder.py` has only been tested against synthetic Scapy captures so far.
- **CIC-IDS2017 Friday labelled flow CSV:** Not yet acquired (do not download without explicit user approval).
- **Offline Network Traffic Extraction (next development stage):** Zeek installation/offline extraction, CICFlowMeter installation/offline flow extraction, connection metadata extraction, DNS events for DGA, flow features for DDoS/port scanning, and runtime feature schema inspection — **not started**.
- **Event normalization, feature engineering, 4 approved detection modules, alert engine, event replay, SQLite store, Streamlit/Plotly dashboard:** All **planned, not started**.
- **Excluded categories (out of scope):** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration (`CIC-Bell-DNS-EXF-2021` deferred).

## Known Limitations & Documentation Gaps
- **`requirements.txt` mixes direct and transitive/dev packages** (full `pip freeze` style, except `pip` itself is omitted).
- **`README.md`** at the repository root is still a 1-line stub (`# network-threat-detection`) with no trailing newline.
- **Missing pre-conversation history:** Exact prompts/commands used for VM setup, APT installation of Wireshark tools, and `.venv` creation/package installation are not available in conversation history.
- **Complete test suite not rerun after `TASK-003`:** Only `tests/test_pcap_builder.py` was executed during `TASK-003`; `tests/test_pcap_inventory.py` remains at its `TASK-002` run (`16 passed in 3.25s`).
- **`ENVIRONMENT.md` minor gap:** Does not yet list `file`/`7z`/`unzip`/`tar`/`unrar`/`rar` (available) or `clamscan`/`freshclam`/`sigtool` (unavailable), or the newly created `docs/security/DATASET_ARTIFACT_AUDIT.md`.
