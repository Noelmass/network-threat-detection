"""Offline Zeek extraction runner for passive PCAP/PCAPNG analysis.

This module invokes Zeek strictly offline using ``-r`` with JSON logging
enabled and exposes only the approved logs (``conn.log``, ``dns.log``,
``ssl.log``, and ``quic.log``) to downstream modules. Unrelated Zeek-generated
logs (e.g., ``http.log``, ``files.log``, ``x509.log``) are ignored.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import heapq
import json
from pathlib import Path
import shutil
import subprocess
import threading
from typing import Any, Iterator

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".pcap", ".pcapng"})

DEFAULT_ZEEK_CANDIDATES: tuple[str, ...] = (
    "/opt/zeek/bin/zeek",
    "/usr/local/zeek/bin/zeek",
    "/usr/bin/zeek",
)
DEFAULT_ZEEK_TIMEOUT_SECONDS: float = 300.0
ALLOWED_LOG_NAMES: tuple[str, ...] = ("conn.log", "dns.log", "ssl.log", "quic.log")
CACHE_MANIFEST_NAME: str = ".zeek_extraction_meta.json"
CACHE_SCHEMA_VERSION: int = 1


class ZeekExtractionError(RuntimeError):
    """Raised when Zeek cannot be located, executed, or cancelled cleanly."""


@dataclass(frozen=True)
class ZeekLogBundle:
    """Paths to the approved Zeek JSON logs produced from a capture."""

    pcap_path: Path
    output_dir: Path
    conn_log: Path | None
    dns_log: Path | None
    ssl_log: Path | None = None
    quic_log: Path | None = None
    reused_existing: bool = False
    extraction_seconds: float = 0.0


@dataclass(frozen=True)
class ZeekEvent:
    """Single normalized Zeek event yielded in chronological order."""

    event_type: str  # "conn", "dns", "ssl", or "quic"
    timestamp: float
    record: dict[str, Any]


def resolve_zeek_executable(preferred: str | None = None) -> str:
    """Locate the Zeek executable without relying solely on shell PATH."""
    if preferred:
        preferred_path = Path(preferred)
        if preferred_path.is_file():
            return str(preferred_path)
        found = shutil.which(preferred)
        if found:
            return found
        raise ZeekExtractionError(f"Configured Zeek executable not found: {preferred}")

    on_path = shutil.which("zeek")
    if on_path:
        return on_path

    for candidate in DEFAULT_ZEEK_CANDIDATES:
        if Path(candidate).is_file():
            return candidate

    raise ZeekExtractionError(
        "Zeek executable not found on PATH or standard locations "
        f"({', '.join(DEFAULT_ZEEK_CANDIDATES)})."
    )


def _optional_log_path(directory: Path, name: str) -> Path | None:
    candidate = directory / name
    return candidate if candidate.is_file() and candidate.stat().st_size > 0 else None


def write_cache_manifest(
    directory: Path,
    *,
    pcap_path: Path | None = None,
    allowed_logs: tuple[str, ...] = ALLOWED_LOG_NAMES,
) -> Path:
    """Record a completion marker after a successful offline Zeek extraction."""
    present_logs = [name for name in allowed_logs if _optional_log_path(directory, name) is not None]
    absent_logs = [name for name in allowed_logs if name not in present_logs]
    payload: dict[str, Any] = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "allowed_logs": list(allowed_logs),
        "present_logs": present_logs,
        "absent_logs": absent_logs,
    }
    if pcap_path is not None and pcap_path.is_file():
        payload["pcap_size_bytes"] = pcap_path.stat().st_size

    manifest_path = directory / CACHE_MANIFEST_NAME
    manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def is_cache_complete(
    directory: Path,
    *,
    pcap_path: Path | None = None,
    required_logs: tuple[str, ...] = ALLOWED_LOG_NAMES,
) -> bool:
    """Return True only when a cache directory has a valid completion marker.

    Prevents legacy/partial caches (e.g., containing only ``conn.log`` and
    ``dns.log`` without a manifest) from silently skipping ``ssl.log``/``quic.log``
    while avoiding unnecessary re-extraction for captures that genuinely contain
    no TLS or QUIC traffic.
    """
    manifest_path = directory / CACHE_MANIFEST_NAME
    if not manifest_path.is_file():
        return False

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False

    if not isinstance(data, dict):
        return False
    if data.get("schema_version") != CACHE_SCHEMA_VERSION:
        return False

    allowed = data.get("allowed_logs")
    if not isinstance(allowed, list) or not set(required_logs).issubset(set(allowed)):
        return False

    present = data.get("present_logs")
    if not isinstance(present, list):
        return False

    # Every log recorded as present must still exist and be non-empty.
    for name in present:
        if not isinstance(name, str) or _optional_log_path(directory, name) is None:
            return False

    # Guard against reusing a cache built for a different-sized capture.
    recorded_size = data.get("pcap_size_bytes")
    if pcap_path is not None and isinstance(recorded_size, int) and pcap_path.is_file():
        if pcap_path.stat().st_size != recorded_size:
            return False

    return any(_optional_log_path(directory, name) is not None for name in required_logs)


def run_zeek_offline(
    pcap_path: Path | str,
    output_dir: Path | str,
    *,
    zeek_bin: str | None = None,
    timeout_seconds: float = DEFAULT_ZEEK_TIMEOUT_SECONDS,
    reuse_existing: bool = True,
    stop_event: threading.Event | None = None,
    on_process_start: Callable[[subprocess.Popen[str]], None] | None = None,
) -> ZeekLogBundle:
    """Run Zeek offline against a PCAP/PCAPNG file and return log locations.

    Only ``conn.log``, ``dns.log``, ``ssl.log``, and ``quic.log`` are returned;
    all other Zeek logs are intentionally ignored. Absent or empty optional
    logs (such as ``ssl.log`` or ``quic.log``) are returned as ``None``.
    """
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero")

    resolved_pcap = Path(pcap_path).expanduser().resolve(strict=False)
    if not resolved_pcap.exists() or not resolved_pcap.is_file():
        raise FileNotFoundError(f"Capture file does not exist: {resolved_pcap}")
    if resolved_pcap.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported capture extension '{resolved_pcap.suffix}'; "
            f"expected one of {sorted(SUPPORTED_EXTENSIONS)}"
        )
    if resolved_pcap.stat().st_size == 0:
        raise ValueError(f"Capture file is empty: {resolved_pcap}")

    resolved_out = Path(output_dir).expanduser().resolve(strict=False)
    resolved_out.mkdir(parents=True, exist_ok=True)

    if reuse_existing and is_cache_complete(resolved_out, pcap_path=resolved_pcap):
        return ZeekLogBundle(
            pcap_path=resolved_pcap,
            output_dir=resolved_out,
            conn_log=_optional_log_path(resolved_out, "conn.log"),
            dns_log=_optional_log_path(resolved_out, "dns.log"),
            ssl_log=_optional_log_path(resolved_out, "ssl.log"),
            quic_log=_optional_log_path(resolved_out, "quic.log"),
            reused_existing=True,
            extraction_seconds=0.0,
        )

    executable = resolve_zeek_executable(zeek_bin)
    command = [
        executable,
        "-r",
        str(resolved_pcap),
        "LogAscii::use_json=T",
    ]

    import time

    started = time.monotonic()
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            command,
            cwd=str(resolved_out),
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if on_process_start is not None:
            on_process_start(process)

        deadline = started + timeout_seconds
        while True:
            if stop_event is not None and stop_event.is_set():
                _terminate_process(process)
                raise ZeekExtractionError("Zeek extraction stopped by user.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process(process)
                raise ZeekExtractionError(
                    f"Zeek extraction timed out after {timeout_seconds:.1f} seconds."
                )
            try:
                stdout, stderr = process.communicate(timeout=min(0.25, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
    except FileNotFoundError as exc:
        raise ZeekExtractionError(f"Zeek executable not found: {executable}") from exc
    except OSError as exc:
        raise ZeekExtractionError(f"Failed to launch Zeek: {exc}") from exc

    elapsed = time.monotonic() - started
    if process.returncode != 0:
        detail = (stderr or stdout or "").strip()
        message = f"Zeek exited with code {process.returncode}"
        if detail:
            message = f"{message}: {detail}"
        raise ZeekExtractionError(message)

    conn_path = _optional_log_path(resolved_out, "conn.log")
    dns_path = _optional_log_path(resolved_out, "dns.log")
    ssl_path = _optional_log_path(resolved_out, "ssl.log")
    quic_path = _optional_log_path(resolved_out, "quic.log")
    if conn_path is None and dns_path is None and ssl_path is None and quic_path is None:
        raise ZeekExtractionError(
            f"Zeek completed but produced none of the approved logs in {resolved_out}"
        )

    write_cache_manifest(resolved_out, pcap_path=resolved_pcap)

    return ZeekLogBundle(
        pcap_path=resolved_pcap,
        output_dir=resolved_out,
        conn_log=conn_path,
        dns_log=dns_path,
        ssl_log=ssl_path,
        quic_log=quic_path,
        reused_existing=False,
        extraction_seconds=elapsed,
    )


def _terminate_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3.0)


def count_json_records(log_path: Path | None) -> int:
    """Count non-empty JSON lines in a Zeek log file."""
    if log_path is None or not log_path.is_file():
        return 0
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        return sum(1 for line in handle if line.strip())


def _iter_zeek_log(log_path: Path | None, event_type: str) -> Iterator[ZeekEvent]:
    if log_path is None or not log_path.is_file():
        return
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            raw_ts = record.get("ts")
            ts = float(raw_ts) if isinstance(raw_ts, (int, float)) else 0.0
            yield ZeekEvent(event_type=event_type, timestamp=ts, record=record)


def iter_zeek_events(
    conn_log: Path | None,
    dns_log: Path | None,
    ssl_log: Path | None = None,
    quic_log: Path | None = None,
) -> Iterator[ZeekEvent]:
    """Stream approved Zeek JSON log records merged in timestamp order.

    Uses bounded-memory incremental reading via ``heapq.merge`` so large logs
    do not need to be loaded entirely into RAM.
    """
    iterators = (
        _iter_zeek_log(conn_log, "conn"),
        _iter_zeek_log(dns_log, "dns"),
        _iter_zeek_log(ssl_log, "ssl"),
        _iter_zeek_log(quic_log, "quic"),
    )
    yield from heapq.merge(
        *iterators,
        key=lambda event: event.timestamp,
    )
