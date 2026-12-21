"""Focused mocked tests for the offline Zeek ingestion runner."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from src.ingestion import zeek_runner
from src.ingestion.zeek_runner import (
    CACHE_MANIFEST_NAME,
    ZeekExtractionError,
    is_cache_complete,
    iter_zeek_events,
    run_zeek_offline,
    write_cache_manifest,
)


class _FakePopen:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "", on_run: Any = None) -> None:
        self.returncode = returncode
        self._stdout = stdout
        self._stderr = stderr
        self._on_run = on_run

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        if self._on_run is not None:
            self._on_run()
        return self._stdout, self._stderr

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


def test_run_zeek_offline_command_and_ignores_extra_logs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"fake-pcap-data")
    out_dir = tmp_path / "zeek_out"
    fake_zeek = tmp_path / "zeek"
    fake_zeek.write_text("#!/bin/sh\n", encoding="utf-8")

    observed: dict[str, Any] = {}

    def create_logs() -> None:
        (out_dir / "conn.log").write_text('{"ts": 10.0, "uid": "C1"}\n', encoding="utf-8")
        (out_dir / "dns.log").write_text('{"ts": 11.0, "uid": "D1", "query": "example.com"}\n', encoding="utf-8")
        (out_dir / "ssl.log").write_text('{"ts": 12.0, "uid": "S1", "version": "TLSv13"}\n', encoding="utf-8")
        # Unrelated log must still be ignored by the returned bundle.
        (out_dir / "http.log").write_text('{"ts": 13.0, "uid": "H1"}\n', encoding="utf-8")

    def fake_popen(command: list[str], **kwargs: Any) -> _FakePopen:
        observed["command"] = command
        observed["kwargs"] = kwargs
        return _FakePopen(returncode=0, on_run=create_logs)

    monkeypatch.setattr(zeek_runner.subprocess, "Popen", fake_popen)

    bundle = run_zeek_offline(pcap, out_dir, zeek_bin=str(fake_zeek), reuse_existing=False)

    assert observed["command"] == [str(fake_zeek), "-r", str(pcap.resolve()), "LogAscii::use_json=T"]
    assert observed["kwargs"]["shell"] is False
    assert Path(observed["kwargs"]["cwd"]) == out_dir.resolve()
    assert bundle.conn_log == (out_dir / "conn.log").resolve()
    assert bundle.dns_log == (out_dir / "dns.log").resolve()
    assert bundle.ssl_log == (out_dir / "ssl.log").resolve()
    assert bundle.quic_log is None
    assert bundle.reused_existing is False


def test_run_zeek_offline_reuses_complete_cache_including_absent_optional_logs(tmp_path: Path) -> None:
    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"fake")
    out_dir = tmp_path / "cached"
    out_dir.mkdir()
    (out_dir / "conn.log").write_text('{"ts": 1.0}\n', encoding="utf-8")
    write_cache_manifest(out_dir, pcap_path=pcap)

    bundle = run_zeek_offline(pcap, out_dir, zeek_bin="/nonexistent/zeek", reuse_existing=True)

    assert bundle.reused_existing is True
    assert bundle.conn_log == (out_dir / "conn.log").resolve()
    assert bundle.dns_log is None
    assert bundle.ssl_log is None
    assert bundle.quic_log is None
    assert is_cache_complete(out_dir, pcap_path=pcap) is True


def test_legacy_unmarked_cache_triggers_reextraction_and_writes_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pcap = tmp_path / "tls_capture.pcap"
    pcap.write_bytes(b"fake-tls-pcap")
    out_dir = tmp_path / "legacy"
    out_dir.mkdir()
    # Legacy cache containing only conn.log and dns.log with no manifest marker.
    (out_dir / "conn.log").write_text('{"ts": 1.0}\n', encoding="utf-8")
    (out_dir / "dns.log").write_text('{"ts": 2.0}\n', encoding="utf-8")
    assert is_cache_complete(out_dir, pcap_path=pcap) is False

    fake_zeek = tmp_path / "zeek"
    fake_zeek.write_text("#!/bin/sh\n", encoding="utf-8")
    runs = 0

    def create_logs() -> None:
        (out_dir / "ssl.log").write_text('{"ts": 3.0, "version": "TLSv10"}\n', encoding="utf-8")

    def fake_popen(command: list[str], **kwargs: Any) -> _FakePopen:
        nonlocal runs
        runs += 1
        return _FakePopen(returncode=0, on_run=create_logs)

    monkeypatch.setattr(zeek_runner.subprocess, "Popen", fake_popen)

    # First run must re-extract and write the completeness marker.
    bundle = run_zeek_offline(pcap, out_dir, zeek_bin=str(fake_zeek), reuse_existing=True)
    assert runs == 1
    assert bundle.reused_existing is False
    assert bundle.ssl_log == (out_dir / "ssl.log").resolve()
    assert (out_dir / CACHE_MANIFEST_NAME).is_file()

    # Subsequent run must reuse without invoking Zeek again.
    bundle2 = run_zeek_offline(pcap, out_dir, zeek_bin=str(fake_zeek), reuse_existing=True)
    assert runs == 1
    assert bundle2.reused_existing is True
    assert bundle2.ssl_log == (out_dir / "ssl.log").resolve()

    # Deleting a log recorded in present_logs invalidates cache completeness.
    (out_dir / "ssl.log").unlink()
    assert is_cache_complete(out_dir, pcap_path=pcap) is False


def test_old_two_log_manifest_triggers_reextraction(tmp_path: Path) -> None:
    pcap = tmp_path / "old.pcap"
    pcap.write_bytes(b"fake")
    out_dir = tmp_path / "old_manifest"
    out_dir.mkdir()
    (out_dir / "conn.log").write_text('{"ts": 1.0}\n', encoding="utf-8")
    (out_dir / "dns.log").write_text('{"ts": 2.0}\n', encoding="utf-8")
    (out_dir / CACHE_MANIFEST_NAME).write_text(
        json.dumps(
            {
                "schema_version": 1,
                "allowed_logs": ["conn.log", "dns.log"],
                "present_logs": ["conn.log", "dns.log"],
                "absent_logs": [],
                "pcap_size_bytes": pcap.stat().st_size,
            }
        ),
        encoding="utf-8",
    )
    assert is_cache_complete(out_dir, pcap_path=pcap) is False


def test_run_zeek_offline_errors_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_dir = tmp_path / "out"
    with pytest.raises(FileNotFoundError):
        run_zeek_offline(tmp_path / "missing.pcap", out_dir)

    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="empty"):
        run_zeek_offline(empty, out_dir)

    bad_ext = tmp_path / "notes.txt"
    bad_ext.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsupported"):
        run_zeek_offline(bad_ext, out_dir)

    pcap = tmp_path / "valid.pcap"
    pcap.write_bytes(b"fake")
    fake_zeek = tmp_path / "zeek"
    fake_zeek.write_text("#!/bin/sh\n", encoding="utf-8")

    monkeypatch.setattr(
        zeek_runner.subprocess,
        "Popen",
        lambda *args, **kwargs: _FakePopen(returncode=1, stderr="simulated zeek failure"),
    )
    with pytest.raises(ZeekExtractionError, match="simulated zeek failure"):
        run_zeek_offline(pcap, out_dir, zeek_bin=str(fake_zeek), reuse_existing=False)


def test_iter_zeek_events_merges_in_timestamp_order(tmp_path: Path) -> None:
    conn = tmp_path / "conn.log"
    dns = tmp_path / "dns.log"
    ssl = tmp_path / "ssl.log"
    quic = tmp_path / "quic.log"
    conn.write_text(
        json.dumps({"ts": 100.0, "uid": "C1"}) + "\n"
        + "not-json\n"
        + json.dumps({"ts": 105.0, "uid": "C2"}) + "\n",
        encoding="utf-8",
    )
    dns.write_text(
        json.dumps({"ts": 102.0, "uid": "D1", "query": "example.com"}) + "\n",
        encoding="utf-8",
    )
    ssl.write_text(
        json.dumps({"ts": 101.0, "uid": "S1", "version": "TLSv10"}) + "\n",
        encoding="utf-8",
    )
    quic.write_text(
        json.dumps({"ts": 103.5, "uid": "Q1", "version": "1"}) + "\n",
        encoding="utf-8",
    )

    events = list(iter_zeek_events(conn, dns, ssl_log=ssl, quic_log=quic))
    assert [(e.event_type, e.timestamp) for e in events] == [
        ("conn", 100.0),
        ("ssl", 101.0),
        ("dns", 102.0),
        ("quic", 103.5),
        ("conn", 105.0),
    ]
