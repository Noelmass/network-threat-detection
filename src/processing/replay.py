"""Incremental PCAP replay manager feeding Zeek events to DetectionEngine.

Processing is strictly offline and passive:
1. Zeek extracts ``conn.log``, ``dns.log``, ``ssl.log``, and ``quic.log``
   offline (or reuses existing extracted JSON logs for the selected capture,
   clearly labeled).
2. Events are read incrementally in chronological order in bounded chunks,
   passed through the six rule-based detectors, and published to the web
   dashboard with live progress and measured throughput.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Any

from src.detection.engine import DetectionEngine
from src.detection.models import Alert, VALID_SEVERITIES, VALID_THREAT_CLASSES
from src.ingestion.zeek_runner import (
    SUPPORTED_EXTENSIONS,
    ZeekExtractionError,
    count_json_records,
    is_cache_complete,
    iter_zeek_events,
    run_zeek_offline,
)

DEFAULT_RAW_DIR: Path = Path("data/raw")
DEFAULT_ZEEK_OUTPUT_ROOT: Path = Path("data/processed/zeek")
_PRE_YEAR_2000_EPOCH = 946684800.0  # 2000-01-01T00:00:00Z
_SLUG_SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_MAX_STORED_ALERTS = 1000

# Known pre-extracted validation directories created during tool verification.
_KNOWN_LOG_ALIASES: dict[str, str] = {
    "ctu_botnet42/botnet-capture-20110810-neris.pcap": "data/processed/zeek/ctu_botnet42_validation",
    "ctu_normal_dns/2015-03-24_capture1-only-dns.pcap": "data/processed/zeek_ctu_dns",
}


@dataclass(frozen=True)
class AvailablePcap:
    """Metadata for a selectable raw capture inside ``data/raw/``."""

    pcap_id: str
    display_name: str
    relative_path: str
    full_path: Path
    size_bytes: int
    has_cached_zeek_logs: bool
    cached_logs_dir: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "pcap_id": self.pcap_id,
            "display_name": self.display_name,
            "relative_path": self.relative_path,
            "size_bytes": self.size_bytes,
            "size_mb": round(self.size_bytes / (1024 * 1024), 2),
            "has_cached_zeek_logs": self.has_cached_zeek_logs,
        }


def _slug_for_pcap(relative_path: str) -> str:
    base = _SLUG_SAFE_RE.sub("_", relative_path.replace("/", "__")).strip("_")
    digest = hashlib.sha256(relative_path.encode("utf-8")).hexdigest()[:8]
    return f"{base}_{digest}"


def _has_zeek_logs(directory: Path, pcap_path: Path | None = None) -> bool:
    return is_cache_complete(directory, pcap_path=pcap_path)


def list_available_pcaps(
    raw_dir: Path | str = DEFAULT_RAW_DIR,
    zeek_output_root: Path | str = DEFAULT_ZEEK_OUTPUT_ROOT,
) -> list[AvailablePcap]:
    """List selectable ``.pcap``/``.pcapng`` files strictly inside ``raw_dir``."""
    root = Path(raw_dir).resolve(strict=False)
    if not root.is_dir():
        return []

    out_root = Path(zeek_output_root).resolve(strict=False)
    project_root = Path.cwd().resolve(strict=False)

    items: list[AvailablePcap] = []
    for candidate in sorted(root.rglob("*"), key=lambda path: str(path)):
        if not candidate.is_file() or candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        resolved = candidate.resolve(strict=False)
        try:
            rel = resolved.relative_to(root).as_posix()
        except ValueError:
            continue

        cached_dir: Path | None = None
        alias_rel = _KNOWN_LOG_ALIASES.get(rel)
        if alias_rel:
            alias_path = (project_root / alias_rel).resolve(strict=False)
            if _has_zeek_logs(alias_path, pcap_path=resolved):
                cached_dir = alias_path
        if cached_dir is None:
            slug_dir = out_root / _slug_for_pcap(rel)
            if _has_zeek_logs(slug_dir, pcap_path=resolved):
                cached_dir = slug_dir

        items.append(
            AvailablePcap(
                pcap_id=rel,
                display_name=f"{candidate.parent.name} / {candidate.name}",
                relative_path=rel,
                full_path=resolved,
                size_bytes=resolved.stat().st_size,
                has_cached_zeek_logs=cached_dir is not None,
                cached_logs_dir=cached_dir,
            )
        )
    return items


def resolve_pcap_by_id(
    pcap_id: str,
    raw_dir: Path | str = DEFAULT_RAW_DIR,
    zeek_output_root: Path | str = DEFAULT_ZEEK_OUTPUT_ROOT,
) -> AvailablePcap:
    """Resolve an allow-listed ``pcap_id`` safely, rejecting path traversal."""
    if not isinstance(pcap_id, str) or not pcap_id.strip():
        raise ValueError("A valid PCAP identifier must be selected.")
    normalized = pcap_id.strip()
    if ".." in Path(normalized).parts or normalized.startswith("/"):
        raise ValueError("Invalid PCAP identifier (path traversal is not allowed).")

    for item in list_available_pcaps(raw_dir=raw_dir, zeek_output_root=zeek_output_root):
        if item.pcap_id == normalized:
            return item
    raise ValueError(f"Unknown or unavailable PCAP dataset: {normalized}")


class ReplayManager:
    """Thread-safe controller for one active offline PCAP replay session."""

    def __init__(
        self,
        *,
        raw_dir: Path | str = DEFAULT_RAW_DIR,
        zeek_output_root: Path | str = DEFAULT_ZEEK_OUTPUT_ROOT,
        chunk_size: int = 250,
    ) -> None:
        self.raw_dir = Path(raw_dir)
        self.zeek_output_root = Path(zeek_output_root)
        self.chunk_size = max(1, chunk_size)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_process: subprocess.Popen[str] | None = None

        self._status: str = "idle"
        self._selected_pcap: str | None = None
        self._selected_display_name: str | None = None
        self._extraction_mode: str | None = None
        self._extraction_seconds: float = 0.0
        self._total_events: int = 0
        self._processed_events: int = 0
        self._conn_events: int = 0
        self._dns_events: int = 0
        self._ssl_events: int = 0
        self._quic_events: int = 0
        self._encrypted_metadata_available: bool | None = None
        self._processing_seconds: float = 0.0
        self._wall_seconds: float = 0.0
        self._events_per_second: float = 0.0
        self._alerts_dropped: int = 0
        self._pace_ms: int = 0
        self._error: str | None = None
        self._notes: list[str] = []
        self._alerts: list[dict[str, Any]] = []
        self._last_updated: float = time.time()

    def start_replay(
        self,
        pcap_id: str,
        *,
        pace_ms: int = 0,
        reuse_cached: bool = True,
        zeek_bin: str | None = None,
    ) -> dict[str, Any]:
        """Start replaying the selected PCAP in a background thread."""
        entry = resolve_pcap_by_id(
            pcap_id,
            raw_dir=self.raw_dir,
            zeek_output_root=self.zeek_output_root,
        )
        clamped_pace_ms = max(0, min(1000, int(pace_ms)))

        with self._lock:
            if self._status in ("extracting", "replaying"):
                raise RuntimeError("A replay is already running. Stop it before starting another.")

            self._stop_event = threading.Event()
            self._status = "extracting"
            self._selected_pcap = entry.pcap_id
            self._selected_display_name = entry.display_name
            self._extraction_mode = None
            self._extraction_seconds = 0.0
            self._total_events = 0
            self._processed_events = 0
            self._conn_events = 0
            self._dns_events = 0
            self._ssl_events = 0
            self._quic_events = 0
            self._encrypted_metadata_available = None
            self._processing_seconds = 0.0
            self._wall_seconds = 0.0
            self._events_per_second = 0.0
            self._alerts_dropped = 0
            self._pace_ms = clamped_pace_ms
            self._error = None
            self._notes = []
            self._alerts = []
            self._last_updated = time.time()

            thread = threading.Thread(
                target=self._run_worker,
                args=(entry, clamped_pace_ms, reuse_cached, zeek_bin, self._stop_event),
                daemon=True,
                name="pcap-replay-worker",
            )
            self._thread = thread
            thread.start()

        return self.get_status()

    def stop_replay(self) -> dict[str, Any]:
        """Signal the active replay (and Zeek subprocess if running) to stop safely."""
        with self._lock:
            self._stop_event.set()
            proc = self._active_process
            thread = self._thread
            if self._status in ("extracting", "replaying"):
                self._status = "stopping"
                self._last_updated = time.time()

        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=3.0)

        with self._lock:
            if self._status == "stopping":
                self._status = "stopped"
                self._last_updated = time.time()
        return self.get_status()

    def wait_for_completion(self, timeout: float = 30.0) -> dict[str, Any]:
        """Wait for the active background replay thread (useful in tests)."""
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
        return self.get_status()

    def _register_process(self, process: subprocess.Popen[str]) -> None:
        with self._lock:
            self._active_process = process

    def _run_worker(
        self,
        entry: AvailablePcap,
        pace_ms: int,
        reuse_cached: bool,
        zeek_bin: str | None,
        stop_event: threading.Event,
    ) -> None:
        wall_start = time.monotonic()
        try:
            target_dir = (
                entry.cached_logs_dir
                if (reuse_cached and entry.cached_logs_dir is not None)
                else (self.zeek_output_root.resolve(strict=False) / _slug_for_pcap(entry.pcap_id))
            )
            bundle = run_zeek_offline(
                entry.full_path,
                target_dir,
                zeek_bin=zeek_bin,
                reuse_existing=reuse_cached,
                stop_event=stop_event,
                on_process_start=self._register_process,
            )
            with self._lock:
                self._active_process = None

            if stop_event.is_set():
                with self._lock:
                    self._status = "stopped"
                    self._wall_seconds = time.monotonic() - wall_start
                    self._last_updated = time.time()
                return

            conn_count = count_json_records(bundle.conn_log)
            dns_count = count_json_records(bundle.dns_log)
            ssl_count = count_json_records(bundle.ssl_log)
            quic_count = count_json_records(bundle.quic_log)
            total = conn_count + dns_count + ssl_count + quic_count
            has_encrypted_metadata = (ssl_count + quic_count) > 0

            notes: list[str] = []
            if bundle.reused_existing:
                mode = "cached_zeek_logs"
                notes.append(
                    "Reused existing offline Zeek JSON logs (conn/dns/ssl/quic) for this capture."
                )
            else:
                mode = "zeek_offline_extraction"
                notes.append(
                    f"Offline Zeek extraction completed in {bundle.extraction_seconds:.2f}s "
                    "before incremental event replay began."
                )
            if not has_encrypted_metadata:
                notes.append(
                    "No TLS (ssl.log) or QUIC (quic.log) metadata records found; "
                    "encrypted-session analysis had no applicable records."
                )
            elif quic_count == 0:
                notes.append(
                    f"TLS metadata available ({ssl_count} ssl.log records); "
                    "no QUIC (quic.log) records present in this capture."
                )
            elif ssl_count == 0:
                notes.append(
                    f"QUIC metadata available ({quic_count} quic.log records); "
                    "no TLS (ssl.log) records present in this capture."
                )
            if pace_ms > 0:
                notes.append(
                    f"Demo pacing enabled ({pace_ms} ms pause per chunk); "
                    "throughput reflects active event processing time."
                )

            with self._lock:
                self._status = "replaying"
                self._extraction_mode = mode
                self._extraction_seconds = bundle.extraction_seconds
                self._total_events = total
                self._encrypted_metadata_available = has_encrypted_metadata
                self._notes = notes
                self._last_updated = time.time()

            engine = DetectionEngine()
            processed = 0
            conn_seen = 0
            dns_seen = 0
            ssl_seen = 0
            quic_seen = 0
            processing_elapsed = 0.0
            anomalous_epoch_noted = False

            chunk_alerts: list[dict[str, Any]] = []
            chunk_count = 0
            chunk_start = time.monotonic()

            for event in iter_zeek_events(
                bundle.conn_log,
                bundle.dns_log,
                ssl_log=bundle.ssl_log,
                quic_log=bundle.quic_log,
            ):
                if stop_event.is_set():
                    break

                if not anomalous_epoch_noted and 0 < event.timestamp < _PRE_YEAR_2000_EPOCH:
                    anomalous_epoch_noted = True
                    with self._lock:
                        self._notes.append(
                            "Anomalous pre-2000 (epoch 1970) timestamps detected in capture "
                            "(e.g., CTU-Normal-20). Replay uses relative intervals for analysis."
                        )

                new_alerts = engine.process_event(event)
                if new_alerts:
                    chunk_alerts.extend(alert.to_dict() for alert in new_alerts)

                processed += 1
                chunk_count += 1
                if event.event_type == "conn":
                    conn_seen += 1
                elif event.event_type == "dns":
                    dns_seen += 1
                elif event.event_type == "ssl":
                    ssl_seen += 1
                elif event.event_type == "quic":
                    quic_seen += 1

                if chunk_count >= self.chunk_size:
                    processing_elapsed += time.monotonic() - chunk_start
                    self._publish_progress(
                        processed=processed,
                        conn_seen=conn_seen,
                        dns_seen=dns_seen,
                        ssl_seen=ssl_seen,
                        quic_seen=quic_seen,
                        processing_elapsed=processing_elapsed,
                        wall_elapsed=time.monotonic() - wall_start,
                        new_alerts=chunk_alerts,
                    )
                    chunk_alerts = []
                    chunk_count = 0
                    if pace_ms > 0 and not stop_event.is_set():
                        stop_event.wait(timeout=pace_ms / 1000.0)
                    chunk_start = time.monotonic()

            # Flush final partial chunk.
            processing_elapsed += time.monotonic() - chunk_start
            self._publish_progress(
                processed=processed,
                conn_seen=conn_seen,
                dns_seen=dns_seen,
                ssl_seen=ssl_seen,
                quic_seen=quic_seen,
                processing_elapsed=processing_elapsed,
                wall_elapsed=time.monotonic() - wall_start,
                new_alerts=chunk_alerts,
            )

            with self._lock:
                self._status = "stopped" if stop_event.is_set() else "completed"
                self._last_updated = time.time()

        except ZeekExtractionError as exc:
            with self._lock:
                self._active_process = None
                if stop_event.is_set():
                    self._status = "stopped"
                else:
                    self._status = "error"
                    self._error = str(exc)
                self._wall_seconds = time.monotonic() - wall_start
                self._last_updated = time.time()
        except Exception as exc:  # pragma: no cover - defensive boundary for worker thread
            with self._lock:
                self._active_process = None
                self._status = "error"
                self._error = f"Replay failed: {exc}"
                self._wall_seconds = time.monotonic() - wall_start
                self._last_updated = time.time()

    def _publish_progress(
        self,
        *,
        processed: int,
        conn_seen: int,
        dns_seen: int,
        ssl_seen: int,
        quic_seen: int,
        processing_elapsed: float,
        wall_elapsed: float,
        new_alerts: list[dict[str, Any]],
    ) -> None:
        eps = (processed / processing_elapsed) if processing_elapsed > 0 else 0.0
        with self._lock:
            self._processed_events = processed
            self._conn_events = conn_seen
            self._dns_events = dns_seen
            self._ssl_events = ssl_seen
            self._quic_events = quic_seen
            self._processing_seconds = processing_elapsed
            self._wall_seconds = wall_elapsed
            self._events_per_second = eps
            if new_alerts:
                remaining = _MAX_STORED_ALERTS - len(self._alerts)
                if remaining > 0:
                    self._alerts.extend(new_alerts[:remaining])
                    if len(new_alerts) > remaining:
                        self._alerts_dropped += len(new_alerts) - remaining
                else:
                    self._alerts_dropped += len(new_alerts)
            self._last_updated = time.time()

    def get_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of replay progress and summary metrics."""
        with self._lock:
            severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
            category_counts = {cat: 0 for cat in VALID_THREAT_CLASSES}
            for alert in self._alerts:
                sev = alert.get("severity")
                cat = alert.get("threat_class")
                if sev in severity_counts:
                    severity_counts[sev] += 1
                if cat in category_counts:
                    category_counts[cat] += 1

            progress_pct = (
                round((self._processed_events / self._total_events) * 100.0, 1)
                if self._total_events > 0
                else (100.0 if self._status == "completed" else 0.0)
            )
            return {
                "status": self._status,
                "selected_pcap": self._selected_pcap,
                "selected_display_name": self._selected_display_name,
                "extraction_mode": self._extraction_mode,
                "extraction_seconds": round(self._extraction_seconds, 2),
                "total_events": self._total_events,
                "processed_events": self._processed_events,
                "conn_events": self._conn_events,
                "dns_events": self._dns_events,
                "ssl_events": self._ssl_events,
                "quic_events": self._quic_events,
                "encrypted_metadata_available": self._encrypted_metadata_available,
                "progress_pct": progress_pct,
                "processing_seconds": round(self._processing_seconds, 3),
                "wall_seconds": round(self._wall_seconds, 3),
                "events_per_second": round(self._events_per_second, 1),
                "pace_ms": self._pace_ms,
                "total_alerts": len(self._alerts),
                "alerts_dropped": self._alerts_dropped,
                "severity_counts": severity_counts,
                "category_counts": category_counts,
                "notes": list(self._notes),
                "error": self._error,
                "last_updated": self._last_updated,
            }

    def get_alerts(
        self,
        *,
        threat_class: str | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return generated alerts filtered optionally by threat class and severity."""
        with self._lock:
            alerts = list(self._alerts)

        if threat_class and threat_class != "ALL":
            alerts = [a for a in alerts if a.get("threat_class") == threat_class]
        if severity and severity != "ALL":
            alerts = [a for a in alerts if a.get("severity") == severity]
        return alerts
