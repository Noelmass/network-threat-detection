"""Focused tests for the four rule-based detectors and standardized Alert schema."""

from __future__ import annotations

from src.detection.beaconing import BeaconingDetector
from src.detection.ddos import DDoSDetector
from src.detection.dga import DGADetector
from src.detection.engine import DetectionEngine
from src.detection.models import VALID_SEVERITIES, VALID_THREAT_CLASSES
from src.detection.port_scan import PortScanDetector
from src.ingestion.zeek_runner import ZeekEvent

_REQUIRED_ALERT_KEYS = {
    "alert_id",
    "timestamp",
    "flow_id",
    "threat_class",
    "severity",
    "confidence_score",
    "source_ip",
    "destination_ip",
    "evidence",
    "description",
    "rule_name",
    "metadata",
}


def _assert_valid_alert(alert_dict: dict, expected_class: str) -> None:
    assert _REQUIRED_ALERT_KEYS.issubset(alert_dict.keys())
    assert alert_dict["threat_class"] == expected_class
    assert alert_dict["threat_class"] in VALID_THREAT_CLASSES
    assert alert_dict["severity"] in VALID_SEVERITIES
    assert isinstance(alert_dict["confidence_score"], int)
    assert 0 <= alert_dict["confidence_score"] <= 100
    assert isinstance(alert_dict["evidence"], list)
    assert len(alert_dict["evidence"]) >= 1
    assert alert_dict["description"]
    assert alert_dict["timestamp"].endswith("+00:00")


def test_ddos_detector_flags_flooding_and_ignores_low_volume() -> None:
    detector = DDoSDetector(
        window_seconds=10.0,
        conn_count_threshold=20,
        distinct_source_threshold=5,
        packet_threshold=100,
    )
    alerts = []
    for i in range(25):
        rec = {
            "uid": f"Cddos{i}",
            "id.orig_h": f"198.51.100.{i % 8 + 1}",
            "id.resp_h": "192.0.2.50",
            "id.resp_p": 80,
            "proto": "tcp",
            "conn_state": "S0",
            "orig_pkts": 6,
            "resp_pkts": 0,
            "orig_ip_bytes": 360,
            "resp_ip_bytes": 0,
        }
        alert = detector.process_conn(rec, 1700000000.0 + (i * 0.1))
        if alert is not None:
            alerts.append(alert)

    # Deduplicated once per (destination, window).
    assert len(alerts) == 1
    data = alerts[0].to_dict()
    _assert_valid_alert(data, "DDoS")
    assert data["destination_ip"] == "192.0.2.50"
    assert data["severity"] == "HIGH"


def test_beaconing_detector_flags_regular_intervals_and_ignores_jittery() -> None:
    detector = BeaconingDetector(min_observations=6, max_cv=0.20)
    alerts = []
    for i in range(6):
        rec = {
            "uid": f"Cbeacon{i}",
            "id.orig_h": "10.0.0.5",
            "id.resp_h": "203.0.113.9",
            "id.resp_p": 443,
            "proto": "tcp",
            "service": "ssl",
        }
        alert = detector.process_conn(rec, 1700000000.0 + (i * 15.0))
        if alert is not None:
            alerts.append(alert)

    assert len(alerts) == 1
    data = alerts[0].to_dict()
    _assert_valid_alert(data, "Botnet C2 Beaconing")
    assert data["source_ip"] == "10.0.0.5"
    assert data["destination_ip"] == "203.0.113.9"
    assert data["metadata"]["cv"] == 0.0

    # Irregular intervals should not trigger.
    detector.reset()
    irregular_ts = [0.0, 2.0, 45.0, 46.0, 130.0, 132.0, 240.0]
    for i, ts in enumerate(irregular_ts):
        rec = {
            "uid": f"Cirr{i}",
            "id.orig_h": "10.0.0.6",
            "id.resp_h": "203.0.113.10",
            "id.resp_p": 80,
            "proto": "tcp",
        }
        assert detector.process_conn(rec, 1700000000.0 + ts) is None


def test_dga_detector_flags_random_looking_domain_and_allows_normal() -> None:
    detector = DGADetector()
    suspicious = detector.process_dns(
        {
            "uid": "Cdga1",
            "id.orig_h": "10.0.0.7",
            "id.resp_h": "8.8.8.8",
            "query": "x9k7q3m8v2z5b1n4p6w0.com",
            "qtype_name": "A",
            "rcode_name": "NXDOMAIN",
        },
        1700000010.0,
    )
    assert suspicious is not None
    data = suspicious.to_dict()
    _assert_valid_alert(data, "DGA Domain")
    assert any("entropy" in item.lower() for item in data["evidence"])

    # Normal everyday domain should not trigger.
    benign = detector.process_dns(
        {
            "uid": "Cok1",
            "id.orig_h": "10.0.0.7",
            "id.resp_h": "8.8.8.8",
            "query": "www.example.com",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
        },
        1700000012.0,
    )
    assert benign is None


def test_port_scan_detector_flags_vertical_and_horizontal_scans() -> None:
    detector = PortScanDetector(
        window_seconds=60.0,
        unique_port_threshold=10,
        unique_host_threshold=15,
        unsuccessful_threshold=5,
    )
    # Vertical scan: many ports on one host.
    v_alerts = []
    for port in range(1, 13):
        rec = {
            "uid": f"Cv{port}",
            "id.orig_h": "192.0.2.99",
            "id.resp_h": "192.0.2.10",
            "id.resp_p": port,
            "conn_state": "S0",
        }
        alert = detector.process_conn(rec, 1700000100.0 + port)
        if alert is not None:
            v_alerts.append(alert)
    assert len(v_alerts) == 1
    _assert_valid_alert(v_alerts[0].to_dict(), "Port Scanning")
    assert v_alerts[0].metadata["scan_type"] == "vertical port"

    # Horizontal scan: many hosts on one port.
    detector.reset()
    h_alerts = []
    for host_idx in range(1, 18):
        rec = {
            "uid": f"Ch{host_idx}",
            "id.orig_h": "192.0.2.88",
            "id.resp_h": f"198.51.100.{host_idx}",
            "id.resp_p": 25,
            "conn_state": "S0",
        }
        alert = detector.process_conn(rec, 1700000200.0 + host_idx)
        if alert is not None:
            h_alerts.append(alert)
    assert len(h_alerts) == 1
    _assert_valid_alert(h_alerts[0].to_dict(), "Port Scanning")
    assert h_alerts[0].metadata["scan_type"] == "horizontal host"


def test_detection_engine_routes_six_approved_classes() -> None:
    engine = DetectionEngine()
    assert VALID_THREAT_CLASSES == (
        "DDoS",
        "Botnet C2 Beaconing",
        "DGA Domain",
        "Port Scanning",
        "Encrypted Session Anomaly",
        "Data Exfiltration Anomaly",
    )
    alerts = engine.process_event(
        ZeekEvent(
            event_type="dns",
            timestamp=1700000000.0,
            record={
                "uid": "Cdns1",
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "8.8.8.8",
                "query": "q7z4k9m2v8x3b6n1p5r0.net",
                "rcode_name": "NXDOMAIN",
            },
        )
    )
    assert len(alerts) == 1
    assert alerts[0].threat_class == "DGA Domain"
    # SSL events route to EncryptedSessionDetector.
    ssl_alerts = engine.process_event(
        ZeekEvent(
            event_type="ssl",
            timestamp=1700000001.0,
            record={
                "uid": "Css1",
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "198.51.100.5",
                "id.resp_p": 443,
                "version": "TLSv10",
                "cipher": "TLS_RSA_WITH_RC4_128_MD5",
            },
        )
    )
    assert len(ssl_alerts) == 1
    assert ssl_alerts[0].threat_class == "Encrypted Session Anomaly"
    # Unknown/ignored event types (e.g., http) must produce no alerts.
    assert engine.process_event(ZeekEvent("http", 1700000002.0, {})) == []
