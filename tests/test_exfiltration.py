"""Focused unit tests for the metadata-based ExfiltrationDetector."""

from __future__ import annotations

from src.detection.exfiltration import ExfiltrationDetector
from src.detection.models import VALID_SEVERITIES, VALID_THREAT_CLASSES


def _assert_valid_exfil_alert(alert_dict: dict) -> None:
    assert alert_dict["threat_class"] == "Data Exfiltration Anomaly"
    assert alert_dict["threat_class"] in VALID_THREAT_CLASSES
    assert alert_dict["severity"] in VALID_SEVERITIES
    assert isinstance(alert_dict["confidence_score"], int)
    assert 0 <= alert_dict["confidence_score"] <= 100
    assert len(alert_dict["evidence"]) >= 1
    assert alert_dict["timestamp"].endswith("+00:00")


def test_high_volume_asymmetric_transfer_flagged_with_unknown_direction() -> None:
    detector = ExfiltrationDetector(
        window_seconds=300.0,
        single_flow_byte_threshold=100_000,
        window_total_byte_threshold=250_000,
        min_asymmetry_ratio=10.0,
        min_repeated_flows=2,
    )
    alerts = []
    for i in range(2):
        alert = detector.process_conn(
            {
                "uid": f"Cex{i}",
                "id.orig_h": "198.51.100.10",
                "id.resp_h": "203.0.113.50",
                "id.resp_p": 65500,
                "proto": "tcp",
                "orig_bytes": 150_000,
                "resp_bytes": 1_000,
                "orig_pkts": 200,
                "resp_pkts": 40,
                "duration": 20.0,
                "local_orig": False,
                "local_resp": False,
            },
            1700000000.0 + (i * 15.0),
        )
        if alert is not None:
            alerts.append(alert)

    assert len(alerts) == 1
    data = alerts[0].to_dict()
    _assert_valid_exfil_alert(data)
    assert data["metadata"]["direction_classification"] == "unknown"
    assert data["metadata"]["byte_ratio"] == 150.0
    assert data["metadata"]["ratio_status"] == "calculated"
    assert "flow-volume asymmetry" in data["description"].lower()


def test_balanced_or_download_heavy_traffic_not_flagged() -> None:
    detector = ExfiltrationDetector()
    # Download-heavy flow (like normal media/HTTP transfer)
    assert (
        detector.process_conn(
            {
                "uid": "Cdl1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "203.0.113.99",
                "id.resp_p": 443,
                "orig_bytes": 200_000,
                "resp_bytes": 1_500_000,
                "local_orig": True,
                "local_resp": False,
            },
            1700000000.0,
        )
        is None
    )
    # Single large balanced transfer without supporting indicators
    assert (
        detector.process_conn(
            {
                "uid": "Cbal1",
                "id.orig_h": "10.0.0.6",
                "id.resp_h": "203.0.113.98",
                "id.resp_p": 443,
                "orig_bytes": 150_000,
                "resp_bytes": 100_000,
                "local_orig": True,
                "local_resp": False,
            },
            1700000010.0,
        )
        is None
    )


def test_missing_reverse_bytes_and_zero_resp_no_div_zero() -> None:
    detector = ExfiltrationDetector(
        single_flow_byte_threshold=100_000,
        window_total_byte_threshold=200_000,
        min_repeated_flows=2,
    )
    # Single flow with missing resp_bytes must NOT alert alone or compute inf ratio.
    assert (
        detector.process_conn(
            {
                "uid": "Cmiss1",
                "id.orig_h": "10.0.0.7",
                "id.resp_h": "203.0.113.70",
                "id.resp_p": 443,
                "orig_bytes": 150_000,
                "orig_pkts": 120,
                "local_orig": True,
                "local_resp": False,
            },
            1700000000.0,
        )
        is None
    )
    # Repeated high-volume transfer with resp_bytes still missing triggers with ratio=None.
    alert = detector.process_conn(
        {
            "uid": "Cmiss2",
            "id.orig_h": "10.0.0.7",
            "id.resp_h": "203.0.113.70",
            "id.resp_p": 443,
            "orig_bytes": 150_000,
            "orig_pkts": 120,
            "local_orig": True,
            "local_resp": False,
        },
        1700000010.0,
    )
    assert alert is not None
    data = alert.to_dict()
    _assert_valid_exfil_alert(data)
    assert data["metadata"]["byte_ratio"] is None
    assert data["metadata"]["ratio_status"] == "unknown_missing_bytes"
    assert data["metadata"]["resp_bytes_observed"] is None
    assert data["metadata"]["direction_classification"] == "outbound"

    # Zero resp_bytes (both numeric 0) must not raise ZeroDivisionError.
    zero_detector = ExfiltrationDetector(
        single_flow_byte_threshold=50_000,
        window_total_byte_threshold=100_000,
        min_repeated_flows=2,
    )
    zero_detector.process_conn(
        {
            "uid": "Cz1",
            "id.orig_h": "10.0.0.8",
            "id.resp_h": "203.0.113.71",
            "orig_bytes": 60_000,
            "resp_bytes": 0,
            "orig_pkts": 50,
            "resp_pkts": 0,
        },
        1700000100.0,
    )
    z_alert = zero_detector.process_conn(
        {
            "uid": "Cz2",
            "id.orig_h": "10.0.0.8",
            "id.resp_h": "203.0.113.71",
            "orig_bytes": 60_000,
            "resp_bytes": 0,
            "orig_pkts": 50,
            "resp_pkts": 0,
        },
        1700000110.0,
    )
    assert z_alert is not None
    assert z_alert.metadata["byte_ratio"] is None
    assert z_alert.metadata["ratio_status"] == "unknown_unidirectional_no_resp_pkts"


def test_direction_classification_with_internal_networks_and_configurable_thresholds() -> None:
    detector = ExfiltrationDetector(
        single_flow_byte_threshold=10_000,
        window_total_byte_threshold=20_000,
        min_asymmetry_ratio=5.0,
        min_repeated_flows=2,
        internal_networks=["147.32.84.0/24"],
    )
    # Inbound transfer to configured internal network should NOT alert as exfiltration.
    assert (
        detector.process_conn(
            {
                "uid": "Cin1",
                "id.orig_h": "198.51.100.5",
                "id.resp_h": "147.32.84.165",
                "orig_bytes": 50_000,
                "resp_bytes": 500,
                "local_orig": False,
                "local_resp": False,
            },
            1700000200.0,
        )
        is None
    )
    # Outbound transfer from configured internal network triggers with outbound basis.
    alert = detector.process_conn(
        {
            "uid": "Cout1",
            "id.orig_h": "147.32.84.165",
            "id.resp_h": "198.51.100.5",
            "orig_bytes": 50_000,
            "resp_bytes": 500,
            "local_orig": False,
            "local_resp": False,
        },
        1700000205.0,
    )
    assert alert is not None
    data = alert.to_dict()
    _assert_valid_exfil_alert(data)
    assert data["metadata"]["direction_classification"] == "outbound"
    assert data["metadata"]["direction_basis"] == "configured_internal_networks"
    assert "outbound data exfiltration" in data["description"].lower()
