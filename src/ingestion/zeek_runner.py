"""Offline Zeek extraction runner for passive PCAP/PCAPNG analysis.

This module invokes Zeek strictly offline using ``-r`` with JSON logging
enabled and exposes only ``conn.log`` and ``dns.log`` to downstream modules.
All other Zeek-generated logs (e.g., ``ssl.log``, ``x509.log``) are ignored
to preserve the approved four-detector prototype scope.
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
ALLOWED_LOG_NAMES: tuple[str, ...] = ("conn.log", "dns.log")


class ZeekExtractionError(RuntimeError):
    """Raised when Zeek cannot be located, executed, or cancelled cleanly."""


@dataclass(frozen=True)
class ZeekLogBundle:
    """Paths to the approved Zeek JSON logs produced from a capture."""

    pcap_path: Path
    output_dir: Path
    conn_log: Path | None
    dns_log: Path | None
    reused_existing: bool = False
    extraction_seconds: float = 0.0


@dataclass(frozen=True)
class ZeekEvent:
    """Single normalized Zeek event yielded in chronological order."""

    event_type: str  # "conn" or "dns"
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


def _has_usable_logs(directory: Path) -> bool:
    conn = directory / "conn.log"
    dns = directory / "dns.log"
    return (conn.is_file() and conn.stat().st_size > 0) or (
        dns.is_file() and dns.stat().st_size > 0
    )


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

    Only ``conn.log`` and ``dns.log`` are returned; all other Zeek logs are
    intentionally ignored.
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

    if reuse_existing and _has_usable_logs(resolved_out):
        conn_path = resolved_out / "conn.log"
        dns_path = resolved_out / "dns.log"
        return ZeekLogBundle(
            pcap_path=resolved_pcap,
            output_dir=resolved_out,
            conn_log=conn_path if conn_path.is_file() else None,
            dns_log=dns_path if dns_path.is_file() else None,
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

    conn_path = resolved_out / "conn.log"
    dns_path = resolved_out / "dns.log"
    if not conn_path.is_file() and not dns_path.is_file():
        raise ZeekExtractionError(
            f"Zeek completed but produced neither conn.log nor dns.log in {resolved_out}"
        )

    return ZeekLogBundle(
        pcap_path=resolved_pcap,
        output_dir=resolved_out,
        conn_log=conn_path if conn_path.is_file() else None,
        dns_log=dns_path if dns_path.is_file() else None,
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
) -> Iterator[ZeekEvent]:
    """Stream ``conn.log`` and ``dns.log`` records merged in timestamp order.

    Uses bounded-memory incremental reading via ``heapq.merge`` so large logs
    do not need to be loaded entirely into RAM.
    """
    conn_iter = _iter_zeek_log(conn_log, "conn")
    dns_iter = _iter_zeek_log(dns_log, "dns")
    yield from heapq.merge(
        conn_iter,
        dns_iter,
        key=lambda event: event.timestamp,
    )
