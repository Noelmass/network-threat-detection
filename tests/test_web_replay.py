"""Focused tests for incremental replay manager and Flask dashboard routes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.processing.replay import ReplayManager, list_available_pcaps, resolve_pcap_by_id
from src.web.app import create_app


def _seed_sample_dataset(tmp_path: Path, rel_name: str = "demo/sample.pcap") -> tuple[Path, Path, str]:
    raw_dir = tmp_path / "raw"
    zeek_root = tmp_path / "zeek"
    pcap_path = raw_dir / rel_name
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    pcap_path.write_bytes(b"placeholder-pcap")

    from src.processing.replay import _slug_for_pcap

    cache_dir = zeek_root / _slug_for_pcap(rel_name)
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Seed synthetic Zeek JSON logs (epoch 1970 to also verify anomaly note, plus DGA query).
    conn_lines = [
        json.dumps({
            "ts": 10.0 + i,
            "uid": f"C{i}",
            "id.orig_h": "10.0.0.1",
            "id.resp_h": "192.0.2.20",
            "id.resp_p": 1000 + i,
            "proto": "tcp",
            "conn_state": "S0",
        })
        for i in range(20)
    ]
    dns_lines = [
        json.dumps({
            "ts": 12.5,
            "uid": "D1",
            "id.orig_h": "10.0.0.1",
            "id.resp_h": "8.8.8.8",
            "query": "z9x8c7v6b5n4m3k2j1h0.com",
            "rcode_name": "NXDOMAIN",
        })
    ]
    (cache_dir / "conn.log").write_text("\n".join(conn_lines) + "\n", encoding="utf-8")
    (cache_dir / "dns.log").write_text("\n".join(dns_lines) + "\n", encoding="utf-8")
    from src.ingestion.zeek_runner import write_cache_manifest

    write_cache_manifest(cache_dir, pcap_path=pcap_path)
    return raw_dir, zeek_root, rel_name


def test_path_traversal_rejected(tmp_path: Path) -> None:
    raw_dir, zeek_root, _ = _seed_sample_dataset(tmp_path)
    items = list_available_pcaps(raw_dir=raw_dir, zeek_output_root=zeek_root)
    assert len(items) == 1
    assert items[0].has_cached_zeek_logs is True

    with pytest.raises(ValueError, match="traversal"):
        resolve_pcap_by_id("../../etc/passwd", raw_dir=raw_dir, zeek_output_root=zeek_root)

    with pytest.raises(ValueError, match="Unknown"):
        resolve_pcap_by_id("demo/nonexistent.pcap", raw_dir=raw_dir, zeek_output_root=zeek_root)


def test_replay_manager_processes_cached_logs_and_reports_alerts(tmp_path: Path) -> None:
    raw_dir, zeek_root, rel_name = _seed_sample_dataset(tmp_path)
    manager = ReplayManager(raw_dir=raw_dir, zeek_output_root=zeek_root, chunk_size=5)

    manager.start_replay(rel_name, pace_ms=0, reuse_cached=True)
    status = manager.wait_for_completion(timeout=10.0)

    assert status["status"] == "completed"
    assert status["extraction_mode"] == "cached_zeek_logs"
    assert status["processed_events"] == 21
    assert status["conn_events"] == 20
    assert status["dns_events"] == 1
    assert status["ssl_events"] == 0
    assert status["quic_events"] == 0
    assert status["encrypted_metadata_available"] is False
    assert status["events_per_second"] > 0
    assert status["total_alerts"] >= 2
    assert any("1970" in note for note in status["notes"])
    assert any("no tls" in note.lower() for note in status["notes"])

    dga_alerts = manager.get_alerts(threat_class="DGA Domain")
    assert len(dga_alerts) == 1
    scan_alerts = manager.get_alerts(threat_class="Port Scanning")
    assert len(scan_alerts) == 1


def test_flask_dashboard_routes_and_filters(tmp_path: Path) -> None:
    raw_dir, zeek_root, rel_name = _seed_sample_dataset(tmp_path)
    app = create_app(raw_dir=raw_dir, zeek_output_root=zeek_root, chunk_size=10)
    client = app.test_client()

    html = client.get("/")
    assert html.status_code == 200
    assert b"PCAP REPLAY" in html.data
    assert b"DNS Tunnelling" not in html.data

    pcaps_resp = client.get("/api/pcaps")
    assert pcaps_resp.status_code == 200
    assert pcaps_resp.get_json()["pcaps"][0]["pcap_id"] == rel_name

    bad_start = client.post("/api/replay/start", json={"pcap_id": "../secret.pcap"})
    assert bad_start.status_code == 400

    start_resp = client.post("/api/replay/start", json={"pcap_id": rel_name, "pace_ms": 0})
    assert start_resp.status_code == 202

    app.config["REPLAY_MANAGER"].wait_for_completion(timeout=10.0)
    status_resp = client.get("/api/status")
    assert status_resp.get_json()["status"] == "completed"

    dga_resp = client.get("/api/alerts?threat_class=DGA%20Domain")
    assert dga_resp.status_code == 200
    assert dga_resp.get_json()["count"] == 1

    bad_filter = client.get("/api/alerts?threat_class=DNS%20Tunnelling")
    assert bad_filter.status_code == 400

    stop_resp = client.post("/api/replay/stop")
    assert stop_resp.status_code == 200
