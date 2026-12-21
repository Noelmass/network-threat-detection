"""Focused mocked tests for the offline Zeek ingestion runner."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from src.ingestion import zeek_runner
from src.ingestion.zeek_runner import (
    ZeekExtractionError,
    iter_zeek_events,
    run_zeek_offline,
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
        # Extra log must be ignored by the returned bundle.
        (out_dir / "ssl.log").write_text('{"ts": 12.0, "uid": "S1"}\n', encoding="utf-8")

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
    assert bundle.reused_existing is False


def test_run_zeek_offline_reuses_existing_logs(tmp_path: Path) -> None:
    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"fake")
    out_dir = tmp_path / "cached"
    out_dir.mkdir()
    (out_dir / "conn.log").write_text('{"ts": 1.0}\n', encoding="utf-8")

    bundle = run_zeek_offline(pcap, out_dir, zeek_bin="/nonexistent/zeek", reuse_existing=True)

    assert bundle.reused_existing is True
    assert bundle.conn_log == (out_dir / "conn.log").resolve()
    assert bundle.dns_log is None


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

    events = list(iter_zeek_events(conn, dns))
    assert [(e.event_type, e.timestamp) for e in events] == [
        ("conn", 100.0),
        ("dns", 102.0),
        ("conn", 105.0),
    ]
