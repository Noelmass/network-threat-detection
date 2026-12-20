# Known Issues, Missing Dependencies, and Risks

**Last updated:** `2026-12-20`

## Unresolved Errors
- **None currently reported** in existing code (`tests/test_pcap_inventory.py` reported 16/16 passed in `TASK-002`; `tests/test_pcap_builder.py` reported 14/14 passed in the final `TASK-003` run after fixing 3 test assertions).
- **Complete test suite not yet rerun:** `tests/test_pcap_inventory.py` and `tests/test_pcap_builder.py` have not yet been executed together after `TASK-003`.

## Missing Dependencies

### External CLI Tools (Required for Future Stages)
- **`zeek`:** Not found on `PATH` during inspection (`exit code 127`). Required before offline Zeek log extraction can be implemented.
- **`cicflowmeter`:** Not found on `PATH` during inspection (`exit code 127`). Required before bidirectional flow extraction can be implemented. Note: whether the Python package or Java implementation will be used has not yet been decided.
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

## Incomplete Features / Pending Work
- **Complete test suite run after `TASK-003`:** Needs to be executed (`.venv/bin/python -m pytest -v`).
- **Package re-exports:** `src/pcap/__init__.py` currently exports only `inventory.py` symbols (not `builder.py` symbols) because `TASK-003` restricted edits to the two new builder files.
- **Dataset layout (`data/raw/`, `data/processed/`, `data/sample_pcaps/`, `models/`, `logs/`):** Listed in `.gitignore` but directories do not exist yet.
- **Real sample capture validation:** Neither `inventory.py` nor `builder.py` has been tested against real-world or public-dataset PCAP/PCAPNG files yet (synthetic Scapy-generated captures only).
- **Zeek extraction, CICFlowMeter extraction, event normalization, feature engineering, ML detection, alert engine, event replay, SQLite store, Streamlit/Plotly dashboard:** All **planned, not started**.

## Known Limitations & Documentation Gaps
- **`requirements.txt` mixes direct and transitive/dev packages** (full `pip freeze` style, except `pip` itself is omitted).
- **`README.md`** at the repository root is still a 1-line stub (`# network-threat-detection`) with no trailing newline.
- **Missing pre-conversation history:** Exact prompts/commands used for VM setup, APT installation of Wireshark tools, and `.venv` creation/package installation are not available in conversation history.
- **Complete test suite not rerun after `TASK-003`:** Only `tests/test_pcap_builder.py` was executed during `TASK-003`; `tests/test_pcap_inventory.py` remains at its `TASK-002` run (`16 passed in 3.25s`).
- **Note on `ARCHITECTURE.md` / `TECHNICAL_DECISIONS.md`:** Those two files were not part of the `TASK-005` update scope and still show `TASK-003` as proposed/pending until updated in a future doc pass.
