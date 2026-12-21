"""Focused unit tests for the metadata-based EncryptedSessionDetector."""

from __future__ import annotations

from pathlib import Path

from src.detection.encrypted_session import EncryptedSessionDetector
from src.detection.models import VALID_SEVERITIES, VALID_THREAT_CLASSES


def _assert_valid_encrypted_alert(alert_dict: dict) -> None:
    assert alert_dict["threat_class"] == "Encrypted Session Anomaly"
    assert alert_dict["threat_class"] in VALID_THREAT_CLASSES
    assert alert_dict["severity"] in VALID_SEVERITIES
    assert isinstance(alert_dict["confidence_score"], int)
    assert 0 <= alert_dict["confidence_score"] <= 100
    assert len(alert_dict["evidence"]) >= 1
    assert "not confirmed malware" in alert_dict["description"].lower()
    assert alert_dict["timestamp"].endswith("+00:00")


def test_deprecated_tls_version_flagged() -> None:
    detector = EncryptedSessionDetector()
    alert = detector.process_ssl(
        {
            "uid": "Css1",
            "id.orig_h": "10.0.0.5",
            "id.orig_p": 51234,
            "id.resp_h": "198.51.100.10",
            "id.resp_p": 443,
            "version": "TLSv10",
            "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA",
            "established": True,
            "resumed": False,
        },
        1700000000.0,
    )
    assert alert is not None
    data = alert.to_dict()
    _assert_valid_encrypted_alert(data)
    assert "deprecated_tls_version" in data["metadata"]["indicators"]
    assert data["metadata"]["fingerprints_available"] is False


def test_weak_cipher_flagged_even_on_tls12() -> None:
    detector = EncryptedSessionDetector()
    alert = detector.process_ssl(
        {
            "uid": "Css2",
            "id.orig_h": "10.0.0.5",
            "id.resp_h": "198.51.100.11",
            "id.resp_p": 443,
            "version": "TLSv12",
            "cipher": "TLS_RSA_WITH_RC4_128_MD5",
            "established": True,
        },
        1700000005.0,
    )
    assert alert is not None
    data = alert.to_dict()
    _assert_valid_encrypted_alert(data)
    assert "weak_cipher" in data["metadata"]["indicators"]
    assert any("rc4" in item.lower() for item in data["evidence"])


def test_benign_modern_tls_and_missing_sni_produce_no_alert() -> None:
    detector = EncryptedSessionDetector()
    # Modern TLS 1.3 without SNI must NOT alert.
    assert (
        detector.process_ssl(
            {
                "uid": "Cok1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "198.51.100.20",
                "id.resp_p": 443,
                "version": "TLSv13",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "curve": "x25519",
                "established": True,
                "resumed": False,
            },
            1700000010.0,
        )
        is None
    )
    # Failed handshake alone without suspicious indicators must NOT alert.
    assert (
        detector.process_ssl(
            {
                "uid": "Cfail1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "198.51.100.21",
                "id.resp_p": 443,
                "established": False,
                "ssl_history": "C",
            },
            1700000012.0,
        )
        is None
    )


def test_quic_anomaly_and_benign_quic_handling() -> None:
    detector = EncryptedSessionDetector()
    # Normal RFC 9000 v1 with h3 and missing SNI must NOT alert.
    assert (
        detector.process_quic(
            {
                "uid": "Cqok1",
                "id.orig_h": "10.0.0.8",
                "id.resp_h": "203.0.113.5",
                "id.resp_p": 443,
                "version": "1",
                "client_protocol": "h3",
                "history": "CH",
            },
            1700000020.0,
        )
        is None
    )
    # Legacy/anomalous QUIC version and unexpected client_protocol MUST alert.
    alert = detector.process_quic(
        {
            "uid": "Cqbad1",
            "id.orig_h": "10.0.0.8",
            "id.resp_h": "203.0.113.6",
            "id.resp_p": 9443,
            "version": "Q043",
            "client_protocol": "custom-c2",
            "history": "C",
        },
        1700000025.0,
    )
    assert alert is not None
    data = alert.to_dict()
    _assert_valid_encrypted_alert(data)
    assert data["metadata"]["protocol"] == "QUIC"
    assert "legacy_draft_quic_version" in data["metadata"]["indicators"]
    assert "unusual_quic_client_protocol" in data["metadata"]["indicators"]


def test_missing_optional_fields_and_optional_fingerprints(tmp_path: Path) -> None:
    # Minimal record missing version, cipher, curve, SNI, fingerprints must not crash or alert.
    detector = EncryptedSessionDetector()
    assert detector.process_ssl({"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}, 1.0) is None
    assert detector.process_quic({"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}, 2.0) is None

    # A rare/unknown JA3 fingerprint WITHOUT a reference match must NOT alert on its own.
    assert (
        detector.process_ssl(
            {
                "uid": "Cfp1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "198.51.100.30",
                "id.resp_p": 443,
                "version": "TLSv13",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "ja3": "00000000000000000000000000000000",
            },
            1700000030.0,
        )
        is None
    )

    # Matching an explicit caller-supplied local reference list flags with fingerprint metadata.
    ref_file = tmp_path / "synthetic_test_fps.txt"
    ref_file.write_text("# Synthetic unit-test placeholder only\n00000000000000000000000000000001\n", encoding="utf-8")
    ref_detector = EncryptedSessionDetector(known_bad_fingerprints_path=ref_file)
    matched = ref_detector.process_ssl(
        {
            "uid": "Cfp2",
            "id.orig_h": "10.0.0.5",
            "id.resp_h": "198.51.100.31",
            "id.resp_p": 443,
            "version": "TLSv13",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "ja3": "00000000000000000000000000000001",
            "ja4": "synthetic_ja4_placeholder",
        },
        1700000035.0,
    )
    assert matched is not None
    data = matched.to_dict()
    _assert_valid_encrypted_alert(data)
    assert data["metadata"]["fingerprints_available"] is True
    assert data["metadata"]["ja3"] == "00000000000000000000000000000001"
    assert data["metadata"]["ja4"] == "synthetic_ja4_placeholder"
    assert "known_bad_fingerprint_match" in data["metadata"]["indicators"]
