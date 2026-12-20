"""Offline tests for PCAP inventory and validation."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import subprocess
from typing import Any

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap, wrpcapng

from src.pcap import inventory
from src.pcap.inventory import (
    PcapValidationResult,
    compute_sha256,
    inventory_directory,
    validate_pcap,
)

_START_EPOCH = 1700000000.0
_END_EPOCH = 1700000002.5


def _build_synthetic_packets() -> list[Any]:
    """Create two deterministic offline TCP packets with fixed timestamps."""
    pkt1 = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(
        src="192.0.2.1", dst="192.0.2.2"
    ) / TCP(sport=12345, dport=80, flags="S")
    pkt2 = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55") / IP(
        src="192.0.2.2", dst="192.0.2.1"
    ) / TCP(sport=80, dport=12345, flags="SA")
    pkt1.time = _START_EPOCH
    pkt2.time = _END_EPOCH
    return [pkt1, pkt2]


def _expected_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def test_validate_valid_pcap(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())
    original_bytes = pcap_path.read_bytes()
    expected_hash = hashlib.sha256(original_bytes).hexdigest()

    result = validate_pcap(pcap_path)

    assert isinstance(result, PcapValidationResult)
    assert result.is_valid is True
    assert result.errors == ()
    assert result.path == pcap_path.resolve()
    assert result.file_format == "pcap"
    assert result.file_size_bytes == len(original_bytes)
    assert result.packet_count == 2
    assert result.capture_start_time == _expected_iso(_START_EPOCH)
    assert result.capture_end_time == _expected_iso(_END_EPOCH)
    assert result.capture_duration_seconds == pytest.approx(2.5)
    assert result.sha256 == expected_hash
    assert result.capinfos_ok is True
    assert result.tshark_ok is True
    # Confirm source capture file was not modified.
    assert pcap_path.read_bytes() == original_bytes


def test_validate_valid_pcapng(tmp_path: Path) -> None:
    pcapng_path = tmp_path / "sample.pcapng"
    wrpcapng(str(pcapng_path), _build_synthetic_packets())
    expected_hash = hashlib.sha256(pcapng_path.read_bytes()).hexdigest()

    result = validate_pcap(pcapng_path)

    assert result.is_valid is True
    assert result.errors == ()
    assert result.file_format == "pcapng"
    assert result.file_size_bytes == pcapng_path.stat().st_size
    assert result.packet_count == 2
    assert result.capture_start_time == _expected_iso(_START_EPOCH)
    assert result.capture_end_time == _expected_iso(_END_EPOCH)
    assert result.capture_duration_seconds == pytest.approx(2.5)
    assert result.sha256 == expected_hash
    assert result.capinfos_ok is True
    assert result.tshark_ok is True


def test_validate_header_only_zero_packet_pcap(tmp_path: Path) -> None:
    pcap_path = tmp_path / "zero_packets.pcap"
    wrpcap(str(pcap_path), [])

    result = validate_pcap(pcap_path)

    assert result.is_valid is True
    assert result.errors == ()
    assert result.file_format == "pcap"
    assert result.packet_count == 0
    assert result.capture_start_time is None
    assert result.capture_end_time is None
    assert result.capture_duration_seconds is None
    assert result.capinfos_ok is True
    assert result.tshark_ok is True


def test_validate_missing_file(tmp_path: Path) -> None:
    missing_path = tmp_path / "does_not_exist.pcap"

    result = validate_pcap(missing_path)

    assert result.is_valid is False
    assert result.path == missing_path.resolve()
    assert result.sha256 is None
    assert result.capinfos_ok is False
    assert result.tshark_ok is False
    assert any("does not exist" in error for error in result.errors)


def test_validate_directory_path_is_rejected(tmp_path: Path) -> None:
    result = validate_pcap(tmp_path)

    assert result.is_valid is False
    assert any("not a regular file" in error for error in result.errors)


def test_validate_empty_file(tmp_path: Path) -> None:
    empty_path = tmp_path / "empty.pcap"
    empty_path.write_bytes(b"")

    result = validate_pcap(empty_path)

    assert result.is_valid is False
    assert result.file_size_bytes == 0
    assert result.sha256 is None
    assert any("empty" in error.lower() for error in result.errors)


def test_validate_invalid_capture_file(tmp_path: Path) -> None:
    bad_path = tmp_path / "corrupt.pcap"
    payload = b"this is definitely not a valid pcap capture"
    bad_path.write_bytes(payload)

    result = validate_pcap(bad_path)

    assert result.is_valid is False
    assert result.file_size_bytes == len(payload)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.capinfos_ok is False
    assert result.tshark_ok is False
    assert len(result.errors) >= 1


def test_validate_truncated_pcap_file(tmp_path: Path) -> None:
    pcap_path = tmp_path / "truncated.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())
    raw = pcap_path.read_bytes()
    # Keep header and partial packet record so the capture is truncated mid-packet.
    pcap_path.write_bytes(raw[:50])

    result = validate_pcap(pcap_path)

    assert result.is_valid is False
    assert result.sha256 == hashlib.sha256(raw[:50]).hexdigest()
    assert len(result.errors) >= 1


def test_validate_unreadable_file(tmp_path: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("Permission restriction test is not reliable when running as root")

    pcap_path = tmp_path / "unreadable.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())
    pcap_path.chmod(0o000)
    try:
        result = validate_pcap(pcap_path)
    finally:
        pcap_path.chmod(0o644)

    assert result.is_valid is False
    assert any("not readable" in error.lower() for error in result.errors)


def test_directory_inventory_recursive_and_filtered(tmp_path: Path) -> None:
    nested = tmp_path / "sub" / "deep"
    nested.mkdir(parents=True)

    pcap_a = tmp_path / "alpha.pcap"
    pcapng_b = nested / "beta.PCAPNG"
    invalid_c = tmp_path / "sub" / "broken.PCAP"
    ignored_txt = tmp_path / "notes.txt"
    ignored_dir = tmp_path / "folder.pcap"

    wrpcap(str(pcap_a), _build_synthetic_packets())
    wrpcapng(str(pcapng_b), _build_synthetic_packets())
    invalid_c.write_bytes(b"corrupt data")
    ignored_txt.write_text("not a capture", encoding="utf-8")
    ignored_dir.mkdir()

    results = inventory_directory(tmp_path)

    assert [r.path for r in results] == sorted(
        [pcap_a.resolve(), pcapng_b.resolve(), invalid_c.resolve()],
        key=str,
    )
    by_name = {r.path.name: r for r in results}
    assert by_name["alpha.pcap"].is_valid is True
    assert by_name["beta.PCAPNG"].is_valid is True
    assert by_name["broken.PCAP"].is_valid is False


def test_directory_inventory_invalid_root(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        inventory_directory(tmp_path / "missing_dir")

    file_path = tmp_path / "file.pcap"
    file_path.write_bytes(b"abc")
    with pytest.raises(NotADirectoryError):
        inventory_directory(file_path)


def test_missing_executables_are_handled(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())

    result = validate_pcap(
        pcap_path,
        capinfos_bin="nonexistent_capinfos_binary",
        tshark_bin="nonexistent_tshark_binary",
    )

    assert result.is_valid is False
    assert result.capinfos_ok is False
    assert result.tshark_ok is False
    assert any("nonexistent_capinfos_binary" in err for err in result.errors)
    assert any("nonexistent_tshark_binary" in err for err in result.errors)


def test_command_timeouts_are_handled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())

    def fake_run(
        command: list[str],
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=command, timeout=kwargs["timeout"])

    monkeypatch.setattr(inventory.subprocess, "run", fake_run)

    result = validate_pcap(pcap_path, timeout_seconds=1.5)

    assert result.is_valid is False
    assert result.capinfos_ok is False
    assert result.tshark_ok is False
    assert any("capinfos timed out" in err for err in result.errors)
    assert any("tshark timed out" in err for err in result.errors)


def test_tshark_failure_marks_result_invalid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())
    real_run = subprocess.run
    observed_calls: list[dict[str, Any]] = []

    def fake_run(
        command: list[str],
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        observed_calls.append({"command": command, "kwargs": kwargs})
        if command[0] == "tshark":
            return subprocess.CompletedProcess(
                args=command,
                returncode=2,
                stdout="",
                stderr="simulated tshark read failure",
            )
        return real_run(command, **kwargs)

    monkeypatch.setattr(inventory.subprocess, "run", fake_run)

    result = validate_pcap(pcap_path, timeout_seconds=7.0)

    assert result.is_valid is False
    assert result.capinfos_ok is True
    assert result.tshark_ok is False
    assert result.packet_count == 2
    assert any("simulated tshark read failure" in err for err in result.errors)
    assert len(observed_calls) == 2
    for call in observed_calls:
        assert call["kwargs"]["shell"] is False
        assert call["kwargs"]["timeout"] == 7.0


def test_invalid_timeout_raises(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())

    with pytest.raises(ValueError):
        validate_pcap(pcap_path, timeout_seconds=0)

    with pytest.raises(ValueError):
        inventory_directory(tmp_path, timeout_seconds=-5)


def test_compute_sha256_and_to_dict(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())

    digest = compute_sha256(pcap_path)
    assert digest == hashlib.sha256(pcap_path.read_bytes()).hexdigest()

    with pytest.raises(ValueError):
        compute_sha256(pcap_path, chunk_size=0)

    result = validate_pcap(pcap_path)
    as_dict = result.to_dict()
    assert as_dict["path"] == str(pcap_path.resolve())
    assert as_dict["is_valid"] is True
    assert as_dict["errors"] == []
    assert as_dict["sha256"] == digest
