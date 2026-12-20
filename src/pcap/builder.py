"""Offline PCAP/PCAPNG builder and JSON scenario manifest generator.

All operations in this module are strictly passive and offline. Source
capture files are never modified, intermediate and staged files are kept
in temporary directories cleaned up automatically, and external CLI tools
(``editcap``, ``mergecap``) are executed with ``shell=False`` and timeouts.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any

from src.pcap.inventory import (
    DEFAULT_TIMEOUT_SECONDS,
    PcapValidationResult,
    validate_pcap,
)

_DEFAULT_PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
_REQUIRED_OUTPUT_EXTENSION: str = ".pcapng"


class PcapBuildError(RuntimeError):
    """Raised when building, validating, or finalizing a combined capture fails."""


@dataclass(frozen=True)
class SourceCapture:
    """Specification for a single input capture included in a build."""

    file_path: Path | str
    scenario_name: str
    expected_category: str
    timestamp_offset_seconds: float = 0.0


@dataclass(frozen=True)
class SourceManifestEntry:
    """Portable manifest entry describing one validated source capture."""

    source_filename: str
    source_path: str
    source_sha256: str
    scenario_name: str
    expected_category: str
    original_capture_start_time: str | None
    original_capture_end_time: str | None
    applied_timestamp_offset_seconds: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "source_filename": self.source_filename,
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "scenario_name": self.scenario_name,
            "expected_category": self.expected_category,
            "original_capture_start_time": self.original_capture_start_time,
            "original_capture_end_time": self.original_capture_end_time,
            "applied_timestamp_offset_seconds": self.applied_timestamp_offset_seconds,
        }


@dataclass(frozen=True)
class BuildManifest:
    """Scenario manifest written alongside a combined PCAPNG output."""

    output_filename: str
    output_path: str
    created_at: str
    output_packet_count: int
    output_sha256: str
    sources: tuple[SourceManifestEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "output_filename": self.output_filename,
            "output_path": self.output_path,
            "created_at": self.created_at,
            "output_packet_count": self.output_packet_count,
            "output_sha256": self.output_sha256,
            "sources": [source.to_dict() for source in self.sources],
        }


@dataclass(frozen=True)
class PcapBuildResult:
    """Result returned by :func:`build_pcap`."""

    output_path: Path
    manifest_path: Path
    manifest: BuildManifest
    output_validation: PcapValidationResult


def _validate_timeout(timeout_seconds: float) -> None:
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a finite number greater than zero")


def _format_offset(offset_seconds: float) -> str:
    """Format a finite timestamp offset without scientific notation."""
    formatted = f"{offset_seconds:.9f}".rstrip("0").rstrip(".")
    return "0" if formatted in {"", "-0"} else formatted


def _format_portable_path(path: Path, project_root: Path) -> str:
    """Return a project-relative POSIX path when inside project_root, else filename."""
    resolved_path = path.resolve(strict=False)
    resolved_root = project_root.resolve(strict=False)
    try:
        return resolved_path.relative_to(resolved_root).as_posix()
    except ValueError:
        return resolved_path.name


def _run_command(
    command: list[str],
    timeout_seconds: float,
) -> subprocess.CompletedProcess[str]:
    """Execute an offline CLI command safely with shell disabled and a timeout."""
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


def _resolve_manifest_path(output_path: Path, manifest_path: Path | str | None) -> Path:
    if manifest_path is None:
        return output_path.with_suffix(".manifest.json")
    return Path(manifest_path).expanduser().resolve(strict=False)


def _validate_and_deduplicate_sources(
    sources: Sequence[SourceCapture],
) -> list[tuple[SourceCapture, Path]]:
    """Validate source metadata fields and reject empty lists or duplicates."""
    if not sources:
        raise ValueError("At least one source capture must be provided")

    validated_pairs: list[tuple[SourceCapture, Path]] = []
    seen_paths: set[Path] = set()

    for index, source in enumerate(sources):
        if not isinstance(source.scenario_name, str) or not source.scenario_name.strip():
            raise ValueError(f"Source at index {index} has an empty scenario_name")
        if (
            not isinstance(source.expected_category, str)
            or not source.expected_category.strip()
        ):
            raise ValueError(f"Source at index {index} has an empty expected_category")
        if (
            isinstance(source.timestamp_offset_seconds, bool)
            or not math.isfinite(source.timestamp_offset_seconds)
        ):
            raise ValueError(
                f"Source at index {index} has a non-finite timestamp_offset_seconds: "
                f"{source.timestamp_offset_seconds!r}"
            )

        resolved_path = Path(source.file_path).expanduser().resolve(strict=False)
        if resolved_path in seen_paths:
            raise ValueError(f"Duplicate source capture path: {resolved_path}")
        seen_paths.add(resolved_path)

        normalized_source = SourceCapture(
            file_path=resolved_path,
            scenario_name=source.scenario_name.strip(),
            expected_category=source.expected_category.strip(),
            timestamp_offset_seconds=float(source.timestamp_offset_seconds),
        )
        validated_pairs.append((normalized_source, resolved_path))

    return validated_pairs


def _validate_source_captures(
    source_pairs: Sequence[tuple[SourceCapture, Path]],
    *,
    timeout_seconds: float,
    capinfos_bin: str,
    tshark_bin: str,
) -> list[PcapValidationResult]:
    """Validate every source capture via inventory.validate_pcap before building."""
    validations: list[PcapValidationResult] = []
    for _, source_path in source_pairs:
        result = validate_pcap(
            source_path,
            timeout_seconds=timeout_seconds,
            capinfos_bin=capinfos_bin,
            tshark_bin=tshark_bin,
        )
        if not result.is_valid:
            joined_errors = "; ".join(result.errors) or "unknown validation error"
            raise PcapBuildError(
                f"Source capture failed validation ({source_path}): {joined_errors}"
            )
        if result.packet_count is None or result.packet_count <= 0:
            raise PcapBuildError(
                f"Source capture contains zero packets and cannot be built: {source_path}"
            )
        if not result.sha256:
            raise PcapBuildError(
                f"Source capture SHA-256 hash is unavailable: {source_path}"
            )
        validations.append(result)
    return validations


def _adjust_timestamps(
    source_path: Path,
    destination_path: Path,
    offset_seconds: float,
    *,
    timeout_seconds: float,
    editcap_bin: str,
) -> Path:
    """Apply a relative timestamp offset using Editcap and write PCAPNG."""
    command = [
        editcap_bin,
        "-t",
        _format_offset(offset_seconds),
        "-F",
        "pcapng",
        str(source_path),
        str(destination_path),
    ]
    try:
        completed = _run_command(command, timeout_seconds)
    except FileNotFoundError as exc:
        raise PcapBuildError(f"Required executable not found: {editcap_bin}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PcapBuildError(
            f"editcap timed out after {timeout_seconds} seconds for {source_path}"
        ) from exc
    except OSError as exc:
        raise PcapBuildError(f"Failed to execute {editcap_bin}: {exc}") from exc

    if completed.returncode != 0:
        raise PcapBuildError(_format_command_error("editcap", completed))
    return destination_path


def _merge_captures(
    input_paths: Sequence[Path],
    destination_path: Path,
    *,
    timeout_seconds: float,
    mergecap_bin: str,
) -> Path:
    """Combine one or more captures into a single PCAPNG file using Mergecap."""
    command = [
        mergecap_bin,
        "-F",
        "pcapng",
        "-w",
        str(destination_path),
        *(str(path) for path in input_paths),
    ]
    try:
        completed = _run_command(command, timeout_seconds)
    except FileNotFoundError as exc:
        raise PcapBuildError(f"Required executable not found: {mergecap_bin}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PcapBuildError(
            f"mergecap timed out after {timeout_seconds} seconds"
        ) from exc
    except OSError as exc:
        raise PcapBuildError(f"Failed to execute {mergecap_bin}: {exc}") from exc

    if completed.returncode != 0:
        raise PcapBuildError(_format_command_error("mergecap", completed))
    return destination_path


def _build_manifest(
    source_pairs: Sequence[tuple[SourceCapture, Path]],
    source_validations: Sequence[PcapValidationResult],
    output_path: Path,
    output_validation: PcapValidationResult,
    *,
    project_root: Path,
) -> BuildManifest:
    """Construct a portable BuildManifest from validated source and output results."""
    entries: list[SourceManifestEntry] = []
    for (source, source_path), validation in zip(source_pairs, source_validations):
        entries.append(
            SourceManifestEntry(
                source_filename=source_path.name,
                source_path=_format_portable_path(source_path, project_root),
                source_sha256=validation.sha256 or "",
                scenario_name=source.scenario_name,
                expected_category=source.expected_category,
                original_capture_start_time=validation.capture_start_time,
                original_capture_end_time=validation.capture_end_time,
                applied_timestamp_offset_seconds=source.timestamp_offset_seconds,
            )
        )

    return BuildManifest(
        output_filename=output_path.name,
        output_path=_format_portable_path(output_path, project_root),
        created_at=datetime.now(timezone.utc).isoformat(),
        output_packet_count=output_validation.packet_count or 0,
        output_sha256=output_validation.sha256 or "",
        sources=tuple(entries),
    )


def _serialize_manifest(manifest: BuildManifest) -> str:
    return json.dumps(manifest.to_dict(), indent=2) + "\n"


def _create_backup(target_path: Path, backup_path: Path) -> None:
    """Create a same-filesystem backup without modifying or removing target_path."""
    try:
        os.link(target_path, backup_path)
    except OSError:
        shutil.copy2(target_path, backup_path)


def _commit_staged_files(
    staged_pairs: Sequence[tuple[Path, Path, Path | None]],
) -> None:
    """Transactionally replace destination files with staged files and rollback on error.

    Each item is ``(staged_path, destination_path, backup_path_or_none)``.
    If ``destination_path`` existed before the commit, ``backup_path_or_none``
    holds a backup created before any replacement begins.
    """
    applied: list[tuple[Path, Path | None]] = []
    try:
        for staged_path, destination_path, backup_path in staged_pairs:
            os.replace(staged_path, destination_path)
            applied.append((destination_path, backup_path))
    except OSError as exc:
        rollback_errors: list[str] = []
        for destination_path, backup_path in reversed(applied):
            try:
                if backup_path is not None and backup_path.exists():
                    os.replace(backup_path, destination_path)
                else:
                    destination_path.unlink(missing_ok=True)
            except OSError as rollback_exc:
                rollback_errors.append(
                    f"failed to restore {destination_path}: {rollback_exc}"
                )
        if rollback_errors:
            raise PcapBuildError(
                f"Failed to finalize output files ({exc}); "
                f"rollback errors: {'; '.join(rollback_errors)}"
            ) from exc
        raise PcapBuildError(
            f"Failed to finalize output files ({exc}); previous files were restored"
        ) from exc


def write_manifest(
    manifest: BuildManifest,
    manifest_path: Path | str,
    *,
    overwrite: bool = False,
) -> Path:
    """Safely write a JSON build manifest using same-filesystem staging.

    Args:
        manifest: The manifest object to serialize.
        manifest_path: Target path for the JSON file.
        overwrite: Allow replacing an existing file transactionally.

    Returns:
        Resolved path to the written manifest file.

    Raises:
        FileExistsError: If ``manifest_path`` exists and ``overwrite`` is False.
        PcapBuildError: If staging or replacing the file fails.
    """
    resolved_manifest = Path(manifest_path).expanduser().resolve(strict=False)
    if resolved_manifest.exists() and not overwrite:
        raise FileExistsError(
            f"Manifest file already exists (use overwrite=True): {resolved_manifest}"
        )

    resolved_manifest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        dir=resolved_manifest.parent, prefix=".pcap_manifest_"
    ) as stage_dir_str:
        stage_dir = Path(stage_dir_str)
        staged_manifest = stage_dir / resolved_manifest.name
        staged_manifest.write_text(_serialize_manifest(manifest), encoding="utf-8")

        backup_manifest: Path | None = None
        if resolved_manifest.exists():
            backup_manifest = stage_dir / f".backup_{resolved_manifest.name}"
            _create_backup(resolved_manifest, backup_manifest)

        _commit_staged_files([(staged_manifest, resolved_manifest, backup_manifest)])

    return resolved_manifest


def build_pcap(
    sources: Sequence[SourceCapture],
    output_path: Path | str,
    *,
    manifest_path: Path | str | None = None,
    overwrite: bool = False,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    editcap_bin: str = "editcap",
    mergecap_bin: str = "mergecap",
    capinfos_bin: str = "capinfos",
    tshark_bin: str = "tshark",
    project_root: Path | str | None = None,
) -> PcapBuildResult:
    """Validate, offset, merge, verify, and manifest controlled PCAP captures offline.

    Args:
        sources: Non-empty sequence of :class:`SourceCapture` definitions.
        output_path: Destination ``.pcapng`` file path.
        manifest_path: Optional JSON manifest path (defaults to
            ``output_path.with_suffix('.manifest.json')``).
        overwrite: Allow replacing existing output/manifest files transactionally.
        timeout_seconds: Per-command timeout in seconds for external tools.
        editcap_bin: Executable name or path for Editcap.
        mergecap_bin: Executable name or path for Mergecap.
        capinfos_bin: Executable name or path for Capinfos (passed to inventory).
        tshark_bin: Executable name or path for TShark (passed to inventory).
        project_root: Optional root directory used for portable relative paths
            in the manifest (defaults to the repository root).

    Returns:
        :class:`PcapBuildResult` containing output paths, manifest, and validation.

    Raises:
        ValueError: For invalid arguments, non-``.pcapng`` output extension,
            duplicate source paths, or source/output/manifest path collisions.
        FileExistsError: If destination files already exist and ``overwrite`` is False.
        PcapBuildError: For invalid/zero-packet sources, tool errors, timeouts,
            failed post-merge verification, or commit failures.
    """
    _validate_timeout(timeout_seconds)

    resolved_output = Path(output_path).expanduser().resolve(strict=False)
    if resolved_output.suffix.lower() != _REQUIRED_OUTPUT_EXTENSION:
        raise ValueError(
            f"Output file must use the '{_REQUIRED_OUTPUT_EXTENSION}' extension: "
            f"{resolved_output}"
        )

    resolved_manifest = _resolve_manifest_path(resolved_output, manifest_path)
    if resolved_output == resolved_manifest:
        raise ValueError("output_path and manifest_path must be different files")

    source_pairs = _validate_and_deduplicate_sources(sources)
    source_paths = {path for _, path in source_pairs}
    if resolved_output in source_paths:
        raise ValueError(
            f"output_path must not match a source capture path: {resolved_output}"
        )
    if resolved_manifest in source_paths:
        raise ValueError(
            f"manifest_path must not match a source capture path: {resolved_manifest}"
        )

    if not overwrite:
        if resolved_output.exists():
            raise FileExistsError(
                f"Output file already exists (use overwrite=True): {resolved_output}"
            )
        if resolved_manifest.exists():
            raise FileExistsError(
                f"Manifest file already exists (use overwrite=True): {resolved_manifest}"
            )

    source_validations = _validate_source_captures(
        source_pairs,
        timeout_seconds=timeout_seconds,
        capinfos_bin=capinfos_bin,
        tshark_bin=tshark_bin,
    )

    effective_root = (
        Path(project_root).expanduser().resolve(strict=False)
        if project_root is not None
        else _DEFAULT_PROJECT_ROOT
    )

    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    resolved_manifest.parent.mkdir(parents=True, exist_ok=True)

    with (
        tempfile.TemporaryDirectory(
            dir=resolved_output.parent, prefix=".pcap_build_"
        ) as output_stage_str,
        tempfile.TemporaryDirectory(
            dir=resolved_manifest.parent, prefix=".pcap_manifest_"
        ) as manifest_stage_str,
    ):
        output_stage_dir = Path(output_stage_str)
        manifest_stage_dir = Path(manifest_stage_str)

        prepared_inputs: list[Path] = []
        for index, (source, source_path) in enumerate(source_pairs):
            if source.timestamp_offset_seconds != 0.0:
                adjusted_path = output_stage_dir / f"adjusted_{index}.pcapng"
                _adjust_timestamps(
                    source_path,
                    adjusted_path,
                    source.timestamp_offset_seconds,
                    timeout_seconds=timeout_seconds,
                    editcap_bin=editcap_bin,
                )
                prepared_inputs.append(adjusted_path)
            else:
                prepared_inputs.append(source_path)

        staged_output = output_stage_dir / f"staged_{resolved_output.name}"
        _merge_captures(
            prepared_inputs,
            staged_output,
            timeout_seconds=timeout_seconds,
            mergecap_bin=mergecap_bin,
        )

        output_validation = validate_pcap(
            staged_output,
            timeout_seconds=timeout_seconds,
            capinfos_bin=capinfos_bin,
            tshark_bin=tshark_bin,
        )
        if not output_validation.is_valid:
            joined_errors = "; ".join(output_validation.errors) or "unknown error"
            raise PcapBuildError(
                f"Merged output failed validation ({staged_output}): {joined_errors}"
            )
        if (output_validation.file_format or "").lower() != "pcapng":
            raise PcapBuildError(
                f"Expected merged output format 'pcapng', got "
                f"{output_validation.file_format!r}"
            )
        if output_validation.packet_count is None or output_validation.packet_count <= 0:
            raise PcapBuildError("Merged output contains zero packets")

        manifest = _build_manifest(
            source_pairs,
            source_validations,
            resolved_output,
            output_validation,
            project_root=effective_root,
        )

        staged_manifest = manifest_stage_dir / f"staged_{resolved_manifest.name}"
        staged_manifest.write_text(_serialize_manifest(manifest), encoding="utf-8")

        backup_output: Path | None = None
        backup_manifest: Path | None = None
        if resolved_output.exists():
            backup_output = output_stage_dir / f"backup_{resolved_output.name}"
            _create_backup(resolved_output, backup_output)
        if resolved_manifest.exists():
            backup_manifest = manifest_stage_dir / f"backup_{resolved_manifest.name}"
            _create_backup(resolved_manifest, backup_manifest)

        _commit_staged_files(
            [
                (staged_output, resolved_output, backup_output),
                (staged_manifest, resolved_manifest, backup_manifest),
            ]
        )

    # Re-bind output_validation.path to the finalized destination path.
    final_validation = PcapValidationResult(
        path=resolved_output,
        is_valid=output_validation.is_valid,
        errors=output_validation.errors,
        file_format=output_validation.file_format,
        file_size_bytes=output_validation.file_size_bytes,
        packet_count=output_validation.packet_count,
        capture_start_time=output_validation.capture_start_time,
        capture_end_time=output_validation.capture_end_time,
        capture_duration_seconds=output_validation.capture_duration_seconds,
        sha256=output_validation.sha256,
        capinfos_ok=output_validation.capinfos_ok,
        tshark_ok=output_validation.tshark_ok,
    )

    return PcapBuildResult(
        output_path=resolved_output,
        manifest_path=resolved_manifest,
        manifest=manifest,
        output_validation=final_validation,
    )
