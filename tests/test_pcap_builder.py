"""Offline integration and unit tests for the PCAP builder."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from src.pcap import builder
from src.pcap.builder import (
    BuildManifest,
    PcapBuildError,
    SourceCapture,
    build_pcap,
    write_manifest,
)
from src.pcap.inventory import PcapValidationResult, validate_pcap

_BASE_EPOCH_A = 1700000000.0
_BASE_EPOCH_B = 1700000100.0


def _make_tcp_packets(start_epoch: float, count: int = 2, step: float = 1.0) -> list[Any]:
    packets: list[Any] = []
    for idx in range(count):
        pkt = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(sport=40000 + idx, dport=80, flags="S")
        )
        pkt.time = start_epoch + (idx * step)
        packets.append(pkt)
    return packets


def _make_udp_packets(start_epoch: float, count: int = 2, step: float = 2.0) -> list[Any]:
    packets: list[Any] = []
    for idx in range(count):
        pkt = (
            Ether(src="00:aa:bb:cc:dd:ee", dst="11:22:33:44:55:66")
            / IP(src="198.51.100.1", dst="198.51.100.2")
            / UDP(sport=53000 + idx, dport=53)
        )
        pkt.time = start_epoch + (idx * step)
        packets.append(pkt)
    return packets


def _iso_utc(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_build_single_source_capture_without_editcap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "benign.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=2, step=1.5))
    src_hash_before = _sha256(src)
    output_path = tmp_path / "out" / "single.pcapng"

    called_tools: list[str] = []
    real_run = subprocess.run

    def spy_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        called_tools.append(command[0])
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 15.0
        return real_run(command, **kwargs)

    monkeypatch.setattr(builder.subprocess, "run", spy_run)

    result = build_pcap(
        [SourceCapture(src, "baseline_http", "benign")],
        output_path,
        timeout_seconds=15.0,
    )

    assert "editcap" not in called_tools
    assert called_tools == ["capinfos", "tshark", "mergecap", "capinfos", "tshark"]
    assert result.output_path == output_path.resolve()
    assert result.manifest_path == output_path.with_suffix(".manifest.json").resolve()
    assert result.output_path.exists()
    assert result.manifest_path.exists()
    assert result.output_validation.is_valid is True
    assert result.output_validation.file_format == "pcapng"
    assert result.output_validation.packet_count == 2
    assert result.output_validation.path == output_path.resolve()
    assert _sha256(src) == src_hash_before

    # Confirm no leftover temp staging directories exist.
    assert [p.name for p in output_path.parent.iterdir()] == sorted(
        [output_path.name, result.manifest_path.name]
    )


def test_build_multiple_sources_and_manifest_correctness(tmp_path: Path) -> None:
    src_a = tmp_path / "raw" / "benign.pcap"
    src_b = tmp_path / "raw" / "sim_alert.pcap"
    src_a.parent.mkdir(parents=True)
    wrpcap(str(src_a), _make_tcp_packets(_BASE_EPOCH_A, count=2, step=1.0))
    wrpcap(str(src_b), _make_udp_packets(_BASE_EPOCH_B, count=3, step=2.0))
    hash_a = _sha256(src_a)
    hash_b = _sha256(src_b)

    output_path = tmp_path / "processed" / "combined.pcapng"

    result = build_pcap(
        [
            SourceCapture(src_a, "baseline_http", "benign", 0.0),
            SourceCapture(src_b, "udp_burst", "simulated_malicious", 0.0),
        ],
        output_path,
        project_root=tmp_path,
    )

    assert result.output_validation.is_valid is True
    assert result.output_validation.file_format == "pcapng"
    assert result.output_validation.packet_count == 5
    assert result.output_validation.capture_start_time == _iso_utc(_BASE_EPOCH_A)
    assert result.output_validation.capture_end_time == _iso_utc(_BASE_EPOCH_B + 4.0)

    # Verify manifest JSON schema and portable relative paths.
    manifest_data = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest_data["output_filename"] == "combined.pcapng"
    assert manifest_data["output_path"] == "processed/combined.pcapng"
    assert manifest_data["output_packet_count"] == 5
    assert manifest_data["output_sha256"] == _sha256(output_path)
    assert datetime.fromisoformat(manifest_data["created_at"]).tzinfo is not None

    assert len(manifest_data["sources"]) == 2
    entry_a, entry_b = manifest_data["sources"]
    assert entry_a == {
        "source_filename": "benign.pcap",
        "source_path": "raw/benign.pcap",
        "source_sha256": hash_a,
        "scenario_name": "baseline_http",
        "expected_category": "benign",
        "original_capture_start_time": _iso_utc(_BASE_EPOCH_A),
        "original_capture_end_time": _iso_utc(_BASE_EPOCH_A + 1.0),
        "applied_timestamp_offset_seconds": 0.0,
    }
    assert entry_b == {
        "source_filename": "sim_alert.pcap",
        "source_path": "raw/sim_alert.pcap",
        "source_sha256": hash_b,
        "scenario_name": "udp_burst",
        "expected_category": "simulated_malicious",
        "original_capture_start_time": _iso_utc(_BASE_EPOCH_B),
        "original_capture_end_time": _iso_utc(_BASE_EPOCH_B + 4.0),
        "applied_timestamp_offset_seconds": 0.0,
    }

    # Sources remain byte-for-byte unchanged.
    assert _sha256(src_a) == hash_a
    assert _sha256(src_b) == hash_b


def test_manifest_portability_outside_project_root(tmp_path: Path) -> None:
    fake_repo = tmp_path / "repo"
    fake_repo.mkdir()
    outside_src = tmp_path / "external_source.pcap"
    wrpcap(str(outside_src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    output_path = tmp_path / "external_out.pcapng"

    result = build_pcap(
        [SourceCapture(outside_src, "ext", "benign")],
        output_path,
        project_root=fake_repo,
    )

    manifest_data = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    # Paths outside project_root fall back to bare filenames, not absolute paths.
    assert manifest_data["output_path"] == "external_out.pcapng"
    assert manifest_data["sources"][0]["source_path"] == "external_source.pcap"
    assert str(tmp_path) not in json.dumps(manifest_data)


def test_timestamp_offset_positive_and_negative(tmp_path: Path) -> None:
    src_a = tmp_path / "a.pcap"
    src_b = tmp_path / "b.pcap"
    wrpcap(str(src_a), _make_tcp_packets(_BASE_EPOCH_A, count=2, step=1.0))
    wrpcap(str(src_b), _make_udp_packets(_BASE_EPOCH_B, count=2, step=1.0))
    hash_a = _sha256(src_a)
    hash_b = _sha256(src_b)

    output_path = tmp_path / "shifted.pcapng"
    result = build_pcap(
        [
            SourceCapture(src_a, "shift_forward", "benign", 50.5),
            SourceCapture(src_b, "shift_backward", "benign", -10.0),
        ],
        output_path,
    )

    # Shifted ranges:
    #   src_a: [BASE_A + 50.5, BASE_A + 51.5]
    #   src_b: [BASE_B - 10.0, BASE_B - 9.0] = [BASE_A + 90.0, BASE_A + 91.0]
    assert result.output_validation.capture_start_time == _iso_utc(_BASE_EPOCH_A + 50.5)
    assert result.output_validation.capture_end_time == _iso_utc(_BASE_EPOCH_B - 9.0)
    assert result.output_validation.packet_count == 4

    # Original timestamps and applied offsets are preserved in the manifest.
    manifest_data = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    entry_a, entry_b = manifest_data["sources"]
    assert entry_a["original_capture_start_time"] == _iso_utc(_BASE_EPOCH_A)
    assert entry_a["original_capture_end_time"] == _iso_utc(_BASE_EPOCH_A + 1.0)
    assert entry_a["applied_timestamp_offset_seconds"] == pytest.approx(50.5)
    assert entry_b["original_capture_start_time"] == _iso_utc(_BASE_EPOCH_B)
    assert entry_b["original_capture_end_time"] == _iso_utc(_BASE_EPOCH_B + 1.0)
    assert entry_b["applied_timestamp_offset_seconds"] == pytest.approx(-10.0)

    # Source captures remain untouched.
    assert _sha256(src_a) == hash_a
    assert _sha256(src_b) == hash_b


def test_rejects_missing_invalid_and_zero_packet_sources(tmp_path: Path) -> None:
    missing = tmp_path / "missing.pcap"
    invalid = tmp_path / "invalid.pcap"
    zero_pkt = tmp_path / "zero.pcap"
    invalid.write_bytes(b"not a capture file")
    wrpcap(str(zero_pkt), [])
    output_path = tmp_path / "never_created.pcapng"

    with pytest.raises(PcapBuildError, match="failed validation"):
        build_pcap([SourceCapture(missing, "s", "benign")], output_path)

    with pytest.raises(PcapBuildError, match="failed validation"):
        build_pcap([SourceCapture(invalid, "s", "benign")], output_path)

    with pytest.raises(PcapBuildError, match="zero packets"):
        build_pcap([SourceCapture(zero_pkt, "s", "benign")], output_path)

    assert not output_path.exists()
    assert not output_path.with_suffix(".manifest.json").exists()


def test_rejects_duplicate_source_paths_and_collisions(tmp_path: Path) -> None:
    src = tmp_path / "one.pcap"
    sub = tmp_path / "sub"
    sub.mkdir()
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    non_normalized = sub / ".." / "one.pcap"
    output_path = tmp_path / "out.pcapng"

    with pytest.raises(ValueError, match="Duplicate source capture path"):
        build_pcap(
            [
                SourceCapture(src, "s1", "benign"),
                SourceCapture(non_normalized, "s2", "benign"),
            ],
            output_path,
        )

    # Output or manifest colliding with a source path is rejected even when overwrite=True.
    with pytest.raises(ValueError, match="manifest_path must not match"):
        build_pcap(
            [SourceCapture(src, "s1", "benign")],
            tmp_path / "one.pcapng",
            manifest_path=src,
            overwrite=False,
        )

    src_ng = tmp_path / "src.pcapng"
    wrpcap(str(src_ng), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    with pytest.raises(ValueError, match="output_path must not match"):
        build_pcap(
            [SourceCapture(src_ng, "s1", "benign")],
            src_ng,
            overwrite=True,
        )


def test_rejects_non_pcapng_output_extension(tmp_path: Path) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))

    with pytest.raises(ValueError, match=r"\.pcapng"):
        build_pcap([SourceCapture(src, "s1", "benign")], tmp_path / "out.pcap")

    with pytest.raises(ValueError, match=r"\.pcapng"):
        build_pcap([SourceCapture(src, "s1", "benign")], tmp_path / "out")


def test_existing_output_and_manifest_protection(tmp_path: Path) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    output_path = tmp_path / "existing.pcapng"
    manifest_path = tmp_path / "existing.manifest.json"
    output_path.write_bytes(b"old-output")
    manifest_path.write_text("old-manifest", encoding="utf-8")

    with pytest.raises(FileExistsError):
        build_pcap([SourceCapture(src, "s1", "benign")], output_path)
    assert output_path.read_bytes() == b"old-output"
    assert manifest_path.read_text(encoding="utf-8") == "old-manifest"

    # overwrite=False also protects an existing manifest when output does not exist.
    new_output = tmp_path / "new.pcapng"
    other_manifest = tmp_path / "taken.manifest.json"
    other_manifest.write_text("taken", encoding="utf-8")
    with pytest.raises(FileExistsError):
        build_pcap(
            [SourceCapture(src, "s1", "benign")],
            new_output,
            manifest_path=other_manifest,
        )
    assert not new_output.exists()
    assert other_manifest.read_text(encoding="utf-8") == "taken"

    # Explicit overwrite=True replaces both cleanly.
    result = build_pcap(
        [SourceCapture(src, "s1", "benign")],
        output_path,
        overwrite=True,
    )
    assert result.output_validation.is_valid is True
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["output_packet_count"] == 1


def test_transactional_overwrite_rolls_back_on_manifest_replace_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=2))
    output_path = tmp_path / "live.pcapng"
    manifest_path = output_path.with_suffix(".manifest.json")

    initial_bytes = b"previous-good-output"
    initial_manifest = '{"previous": true}\n'
    output_path.write_bytes(initial_bytes)
    manifest_path.write_text(initial_manifest, encoding="utf-8")

    real_replace = os.replace

    def flaky_replace(src_path: str | os.PathLike[str], dst_path: str | os.PathLike[str]) -> None:
        if Path(dst_path) == manifest_path.resolve():
            raise OSError("simulated disk failure replacing manifest")
        real_replace(src_path, dst_path)

    monkeypatch.setattr(builder.os, "replace", flaky_replace)

    with pytest.raises(PcapBuildError, match="previous files were restored"):
        build_pcap(
            [SourceCapture(src, "s1", "benign")],
            output_path,
            overwrite=True,
        )

    assert output_path.read_bytes() == initial_bytes
    assert manifest_path.read_text(encoding="utf-8") == initial_manifest
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(
        [src.name, output_path.name, manifest_path.name]
    )


def test_rollback_removes_new_output_when_manifest_replace_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    output_path = tmp_path / "fresh.pcapng"
    manifest_path = output_path.with_suffix(".manifest.json")

    real_replace = os.replace

    def flaky_replace(src_path: str | os.PathLike[str], dst_path: str | os.PathLike[str]) -> None:
        if Path(dst_path) == manifest_path.resolve():
            raise OSError("simulated manifest failure")
        real_replace(src_path, dst_path)

    monkeypatch.setattr(builder.os, "replace", flaky_replace)

    with pytest.raises(PcapBuildError, match="previous files were restored"):
        build_pcap([SourceCapture(src, "s1", "benign")], output_path)

    assert not output_path.exists()
    assert not manifest_path.exists()
    assert [p.name for p in tmp_path.iterdir()] == [src.name]


def test_subprocess_failures_and_timeouts_clean_up_temp_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    out_dir = tmp_path / "out"
    output_path = out_dir / "built.pcapng"

    # Missing editcap executable.
    with pytest.raises(PcapBuildError, match="missing_editcap"):
        build_pcap(
            [SourceCapture(src, "s1", "benign", 5.0)],
            output_path,
            editcap_bin="missing_editcap",
        )
    assert list(out_dir.iterdir()) == []

    # Missing mergecap executable.
    with pytest.raises(PcapBuildError, match="missing_mergecap"):
        build_pcap(
            [SourceCapture(src, "s1", "benign", 0.0)],
            output_path,
            mergecap_bin="missing_mergecap",
        )
    assert list(out_dir.iterdir()) == []

    real_run = subprocess.run

    # Timeout during editcap.
    def timeout_editcap(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if command[0] == "editcap":
            raise subprocess.TimeoutExpired(cmd=command, timeout=kwargs["timeout"])
        return real_run(command, **kwargs)

    monkeypatch.setattr(builder.subprocess, "run", timeout_editcap)
    with pytest.raises(PcapBuildError, match="editcap timed out"):
        build_pcap(
            [SourceCapture(src, "s1", "benign", 1.0)],
            output_path,
            timeout_seconds=2.0,
        )
    assert list(out_dir.iterdir()) == []

    # Non-zero return code from mergecap.
    def fail_mergecap(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if command[0] == "mergecap":
            return subprocess.CompletedProcess(
                args=command, returncode=1, stdout="", stderr="simulated merge failure"
            )
        return real_run(command, **kwargs)

    monkeypatch.setattr(builder.subprocess, "run", fail_mergecap)
    with pytest.raises(PcapBuildError, match="simulated merge failure"):
        build_pcap([SourceCapture(src, "s1", "benign")], output_path)
    assert list(out_dir.iterdir()) == []


def test_post_merge_format_mismatch_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    output_path = tmp_path / "wrong_format.pcapng"

    real_validate = validate_pcap

    def fake_validate(path: Path | str, **kwargs: Any) -> PcapValidationResult:
        res = real_validate(path, **kwargs)
        if Path(path).name.startswith("staged_"):
            return PcapValidationResult(
                path=res.path,
                is_valid=True,
                file_format="pcap",
                file_size_bytes=res.file_size_bytes,
                packet_count=res.packet_count,
                capture_start_time=res.capture_start_time,
                capture_end_time=res.capture_end_time,
                capture_duration_seconds=res.capture_duration_seconds,
                sha256=res.sha256,
                capinfos_ok=True,
                tshark_ok=True,
            )
        return res

    monkeypatch.setattr(builder, "validate_pcap", fake_validate)

    with pytest.raises(PcapBuildError, match="Expected merged output format 'pcapng'"):
        build_pcap([SourceCapture(src, "s1", "benign")], output_path)

    assert not output_path.exists()
    assert not output_path.with_suffix(".manifest.json").exists()


def test_write_manifest_overwrite_protection(tmp_path: Path) -> None:
    manifest = BuildManifest(
        output_filename="a.pcapng",
        output_path="a.pcapng",
        created_at=_iso_utc(_BASE_EPOCH_A),
        output_packet_count=1,
        output_sha256="abc",
        sources=(),
    )
    target = tmp_path / "m.json"

    written = write_manifest(manifest, target)
    assert written == target.resolve()
    assert json.loads(target.read_text(encoding="utf-8"))["output_filename"] == "a.pcapng"

    with pytest.raises(FileExistsError):
        write_manifest(manifest, target, overwrite=False)

    write_manifest(manifest, target, overwrite=True)
    assert json.loads(target.read_text(encoding="utf-8"))["output_sha256"] == "abc"


def test_invalid_arguments_raise_value_error(tmp_path: Path) -> None:
    src = tmp_path / "one.pcap"
    wrpcap(str(src), _make_tcp_packets(_BASE_EPOCH_A, count=1))
    output_path = tmp_path / "out.pcapng"

    with pytest.raises(ValueError, match="At least one source"):
        build_pcap([], output_path)

    with pytest.raises(ValueError, match="timeout_seconds"):
        build_pcap([SourceCapture(src, "s1", "benign")], output_path, timeout_seconds=0)

    with pytest.raises(ValueError, match="scenario_name"):
        build_pcap([SourceCapture(src, "   ", "benign")], output_path)

    with pytest.raises(ValueError, match="expected_category"):
        build_pcap([SourceCapture(src, "s1", "")], output_path)

    with pytest.raises(ValueError, match="non-finite"):
        build_pcap(
            [SourceCapture(src, "s1", "benign", float("nan"))],
            output_path,
        )

    with pytest.raises(ValueError, match="must be different files"):
        build_pcap(
            [SourceCapture(src, "s1", "benign")],
            output_path,
            manifest_path=output_path,
        )
