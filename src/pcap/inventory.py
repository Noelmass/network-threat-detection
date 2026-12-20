"""Offline PCAP and PCAPNG inventory and validation utilities.

All operations in this module are strictly passive and read-only. Source
capture files are never modified, and external tools are executed with
``shell=False`` and explicit timeouts.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import subprocess
from typing import Any

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".pcap", ".pcapng"})
DEFAULT_TIMEOUT_SECONDS: float = 30.0
_HASH_CHUNK_SIZE: int = 65536


@dataclass(frozen=True)
class PcapValidationResult:
    """Structured metadata and validation outcome for a capture file."""

    path: Path
    is_valid: bool
    errors: tuple[str, ...] = ()
    file_format: str | None = None
    file_size_bytes: int | None = None
    packet_count: int | None = None
    capture_start_time: str | None = None
    capture_end_time: str | None = None
    capture_duration_seconds: float | None = None
    sha256: str | None = None
    capinfos_ok: bool = False
    tshark_ok: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "path": str(self.path),
            "is_valid": self.is_valid,
            "errors": list(self.errors),
            "file_format": self.file_format,
            "file_size_bytes": self.file_size_bytes,
            "packet_count": self.packet_count,
            "capture_start_time": self.capture_start_time,
            "capture_end_time": self.capture_end_time,
            "capture_duration_seconds": self.capture_duration_seconds,
            "sha256": self.sha256,
            "capinfos_ok": self.capinfos_ok,
            "tshark_ok": self.tshark_ok,
        }


def compute_sha256(file_path: Path | str, chunk_size: int = _HASH_CHUNK_SIZE) -> str:
    """Compute the SHA-256 hex digest of a file without modifying it."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    path = Path(file_path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_timeout(timeout_seconds: float) -> None:
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero")


def _run_command(
    command: list[str],
    timeout_seconds: float,
) -> subprocess.CompletedProcess[str]:
    """Run an offline CLI command safely with shell disabled and a timeout."""
    return subprocess.run(
        command,
        shell=False,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_seconds,
    )


def _format_command_error(tool_name: str, result: subprocess.CompletedProcess[str]) -> str:
    detail = (result.stderr or result.stdout).strip()
    if detail:
        return f"{tool_name} failed with exit code {result.returncode}: {detail}"
    return f"{tool_name} failed with exit code {result.returncode}"


def _parse_int_field(raw_value: str, suffix: str | None = None) -> int:
    value = raw_value.strip()
    if suffix and value.endswith(suffix):
        value = value[: -len(suffix)].strip()
    return int(value)


def _parse_duration_seconds(raw_value: str) -> float | None:
    value = raw_value.strip()
    if value.lower() == "n/a":
        return None
    if value.endswith("seconds"):
        value = value[: -len("seconds")].strip()
    elif value.endswith("second"):
        value = value[: -len("second")].strip()
    return float(value)


def _parse_epoch_to_iso_utc(raw_value: str) -> str | None:
    value = raw_value.strip()
    if value.lower() == "n/a":
        return None
    epoch_seconds = float(value)
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _parse_capinfos_output(stdout: str) -> tuple[dict[str, Any], list[str]]:
    """Parse machine-readable long-format output from capinfos."""
    metadata: dict[str, Any] = {
        "file_format": None,
        "file_size_bytes": None,
        "packet_count": None,
        "capture_start_time": None,
        "capture_end_time": None,
        "capture_duration_seconds": None,
    }
    errors: list[str] = []

    fields: dict[str, str] = {}
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key.strip().lower()] = value.strip()

    if "file type" in fields:
        metadata["file_format"] = fields["file type"] or None

    if "file size" in fields:
        try:
            metadata["file_size_bytes"] = _parse_int_field(fields["file size"], "bytes")
        except ValueError:
            errors.append(f"Unable to parse capinfos file size: {fields['file size']!r}")

    if "number of packets" in fields:
        try:
            metadata["packet_count"] = _parse_int_field(fields["number of packets"])
        except ValueError:
            errors.append(
                f"Unable to parse capinfos packet count: {fields['number of packets']!r}"
            )

    if "capture duration" in fields:
        try:
            metadata["capture_duration_seconds"] = _parse_duration_seconds(
                fields["capture duration"]
            )
        except ValueError:
            errors.append(
                f"Unable to parse capinfos capture duration: {fields['capture duration']!r}"
            )

    if "earliest packet time" in fields:
        try:
            metadata["capture_start_time"] = _parse_epoch_to_iso_utc(
                fields["earliest packet time"]
            )
        except (ValueError, OverflowError, OSError):
            errors.append(
                "Unable to parse capinfos earliest packet time: "
                f"{fields['earliest packet time']!r}"
            )

    if "latest packet time" in fields:
        try:
            metadata["capture_end_time"] = _parse_epoch_to_iso_utc(
                fields["latest packet time"]
            )
        except (ValueError, OverflowError, OSError):
            errors.append(
                "Unable to parse capinfos latest packet time: "
                f"{fields['latest packet time']!r}"
            )

    required_keys = ("file type", "file size", "number of packets")
    missing_keys = [key for key in required_keys if key not in fields]
    if missing_keys:
        errors.append(
            "capinfos output missing expected fields: " + ", ".join(missing_keys)
        )

    return metadata, errors


def _validate_file_prechecks(file_path: Path) -> tuple[int | None, list[str]]:
    """Verify the target exists, is a regular readable file, and is non-empty."""
    errors: list[str] = []

    if not file_path.exists():
        errors.append(f"Capture file does not exist: {file_path}")
        return None, errors

    if not file_path.is_file():
        errors.append(f"Capture path is not a regular file: {file_path}")
        return None, errors

    try:
        file_size = file_path.stat().st_size
    except OSError as exc:
        errors.append(f"Unable to stat capture file {file_path}: {exc}")
        return None, errors

    try:
        with file_path.open("rb") as handle:
            handle.read(0)
    except OSError as exc:
        errors.append(f"Capture file is not readable: {file_path} ({exc})")
        return file_size, errors

    if file_size == 0:
        errors.append(f"Capture file is empty: {file_path}")
        return file_size, errors

    return file_size, errors


def _extract_capinfos_metadata(
    file_path: Path,
    timeout_seconds: float,
    capinfos_bin: str,
) -> tuple[dict[str, Any], list[str], bool]:
    """Run capinfos on a capture file and parse its metadata."""
    command = [
        capinfos_bin,
        "-M",
        "-t",
        "-s",
        "-c",
        "-a",
        "-e",
        "-u",
        "-S",
        "-C",
        str(file_path),
    ]
    empty_metadata: dict[str, Any] = {
        "file_format": None,
        "file_size_bytes": None,
        "packet_count": None,
        "capture_start_time": None,
        "capture_end_time": None,
        "capture_duration_seconds": None,
    }

    try:
        completed = _run_command(command, timeout_seconds)
    except FileNotFoundError:
        return empty_metadata, [f"Required executable not found: {capinfos_bin}"], False
    except subprocess.TimeoutExpired:
        return (
            empty_metadata,
            [f"capinfos timed out after {timeout_seconds} seconds for {file_path}"],
            False,
        )
    except OSError as exc:
        return empty_metadata, [f"Failed to execute {capinfos_bin}: {exc}"], False

    if completed.returncode != 0:
        return empty_metadata, [_format_command_error("capinfos", completed)], False

    metadata, parse_errors = _parse_capinfos_output(completed.stdout)
    return metadata, parse_errors, not parse_errors


def _verify_with_tshark(
    file_path: Path,
    timeout_seconds: float,
    tshark_bin: str,
) -> tuple[bool, list[str]]:
    """Verify that TShark can read the entire capture file offline."""
    command = [tshark_bin, "-r", str(file_path), "-n", "-q"]

    try:
        completed = _run_command(command, timeout_seconds)
    except FileNotFoundError:
        return False, [f"Required executable not found: {tshark_bin}"]
    except subprocess.TimeoutExpired:
        return False, [f"tshark timed out after {timeout_seconds} seconds for {file_path}"]
    except OSError as exc:
        return False, [f"Failed to execute {tshark_bin}: {exc}"]

    if completed.returncode != 0:
        return False, [_format_command_error("tshark", completed)]

    return True, []


def validate_pcap(
    file_path: Path | str,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    capinfos_bin: str = "capinfos",
    tshark_bin: str = "tshark",
) -> PcapValidationResult:
    """Validate a PCAP or PCAPNG file and collect metadata and integrity hash.

    Args:
        file_path: Path to the capture file.
        timeout_seconds: Per-command timeout in seconds for capinfos and tshark.
        capinfos_bin: Executable name or path for Capinfos.
        tshark_bin: Executable name or path for TShark.

    Returns:
        A structured :class:`PcapValidationResult`.
    """
    _validate_timeout(timeout_seconds)
    resolved_path = Path(file_path).expanduser().resolve(strict=False)

    stat_size, errors = _validate_file_prechecks(resolved_path)
    if errors:
        return PcapValidationResult(
            path=resolved_path,
            is_valid=False,
            errors=tuple(errors),
            file_size_bytes=stat_size,
        )

    sha256_digest: str | None = None
    try:
        sha256_digest = compute_sha256(resolved_path)
    except OSError as exc:
        errors.append(f"Failed to calculate SHA-256 for {resolved_path}: {exc}")

    metadata, capinfos_errors, capinfos_ok = _extract_capinfos_metadata(
        resolved_path,
        timeout_seconds=timeout_seconds,
        capinfos_bin=capinfos_bin,
    )
    errors.extend(capinfos_errors)

    tshark_ok, tshark_errors = _verify_with_tshark(
        resolved_path,
        timeout_seconds=timeout_seconds,
        tshark_bin=tshark_bin,
    )
    errors.extend(tshark_errors)

    file_size_bytes = metadata["file_size_bytes"]
    if file_size_bytes is None:
        file_size_bytes = stat_size

    is_valid = (
        not errors
        and sha256_digest is not None
        and capinfos_ok
        and tshark_ok
    )

    return PcapValidationResult(
        path=resolved_path,
        is_valid=is_valid,
        errors=tuple(errors),
        file_format=metadata["file_format"],
        file_size_bytes=file_size_bytes,
        packet_count=metadata["packet_count"],
        capture_start_time=metadata["capture_start_time"],
        capture_end_time=metadata["capture_end_time"],
        capture_duration_seconds=metadata["capture_duration_seconds"],
        sha256=sha256_digest,
        capinfos_ok=capinfos_ok,
        tshark_ok=tshark_ok,
    )


def inventory_directory(
    directory: Path | str,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    capinfos_bin: str = "capinfos",
    tshark_bin: str = "tshark",
) -> list[PcapValidationResult]:
    """Recursively discover and validate PCAP and PCAPNG files in a directory.

    Args:
        directory: Root directory to scan recursively.
        timeout_seconds: Per-command timeout in seconds for each capture file.
        capinfos_bin: Executable name or path for Capinfos.
        tshark_bin: Executable name or path for TShark.

    Returns:
        Sorted list of :class:`PcapValidationResult` entries for discovered files.

    Raises:
        FileNotFoundError: If ``directory`` does not exist.
        NotADirectoryError: If ``directory`` is not a directory.
        ValueError: If ``timeout_seconds`` is not positive.
    """
    _validate_timeout(timeout_seconds)
    root = Path(directory).expanduser().resolve(strict=False)

    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {root}")

    discovered = sorted(
        (
            candidate
            for candidate in root.rglob("*")
            if candidate.is_file() and candidate.suffix.lower() in SUPPORTED_EXTENSIONS
        ),
        key=lambda path: str(path),
    )

    return [
        validate_pcap(
            capture_path,
            timeout_seconds=timeout_seconds,
            capinfos_bin=capinfos_bin,
            tshark_bin=tshark_bin,
        )
        for capture_path in discovered
    ]
