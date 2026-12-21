"""Metadata-based encrypted session anomaly detector for Zeek ssl/quic logs.

Strictly passive: inspects only TLS/SSL and QUIC handshake metadata emitted by
Zeek. Never decrypts payloads, never invents threat-intelligence matches, never
treats missing SNI or a rare fingerprint alone as proof of malware, and never
flags every failed handshake as malicious.
"""

from __future__ import annotations

from collections.abc import Collection
import json
from pathlib import Path
import re
from typing import Any

from src.detection.models import (
    Alert,
    clamp_confidence,
    epoch_to_utc_iso,
    make_alert_id,
    severity_from_score,
)

_SEVERELY_INSECURE_VERSIONS: frozenset[str] = frozenset(
    {"sslv2", "sslv3", "ssl2", "ssl3", "sslv20", "sslv30"}
)
_DEPRECATED_TLS_VERSIONS: frozenset[str] = frozenset(
    {"tlsv10", "tlsv1.0", "tlsv1", "tls10", "tls1.0", "tlsv11", "tlsv1.1", "tls11", "tls1.1"}
)
_WEAK_CIPHER_TOKENS: tuple[tuple[str, str], ...] = (
    ("null", "NULL encryption"),
    ("export", "EXPORT-grade cipher"),
    ("anon", "anonymous key exchange"),
    ("adh", "anonymous Diffie-Hellman"),
    ("aecdh", "anonymous ECDH"),
    ("rc4", "RC4 stream cipher"),
    ("rc2", "RC2 cipher"),
    ("idea", "IDEA cipher"),
    ("3des", "3DES legacy block cipher"),
    ("des_cbc", "DES-CBC legacy cipher"),
    ("des40", "40-bit DES cipher"),
    ("_des_", "DES legacy cipher"),
    ("_md5", "MD5 integrity/MAC"),
)
_WEAK_CURVE_PREFIXES: tuple[str, ...] = (
    "secp160",
    "secp192",
    "sect163",
    "sect193",
)
_STANDARD_TLS_PORTS: frozenset[int] = frozenset(
    {443, 465, 587, 636, 853, 993, 995, 8443}
)
_STANDARD_QUIC_VERSIONS: frozenset[str] = frozenset(
    {"1", "v1", "rfc9000", "0x00000001", "00000001", "2", "v2", "rfc9369", "0x6b3343cf", "6b3343cf"}
)
_LEGACY_QUIC_VERSION_RE = re.compile(r"^(q0\d{2}|draft[-_]?\d+|(?:0x)?ff0000[0-9a-f]{2})$", re.IGNORECASE)
_STANDARD_QUIC_PROTO_PREFIXES: tuple[str, ...] = ("h3", "hq", "doq", "http", "quic", "moq")
_FINGERPRINT_FIELDS: tuple[str, ...] = ("ja3", "ja3s", "ja4", "ja4s")


def _load_known_bad_fingerprints(
    fingerprints: Collection[str] | None,
    reference_path: Path | str | None,
) -> frozenset[str]:
    """Load an optional local reference list of known-bad fingerprints.

    No fingerprint values are hardcoded or fabricated.
    """
    loaded: set[str] = set()
    if fingerprints:
        for item in fingerprints:
            if isinstance(item, str) and item.strip():
                loaded.add(item.strip().lower())

    if reference_path is None:
        return frozenset(loaded)

    path = Path(reference_path)
    if not path.is_file():
        return frozenset(loaded)

    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_text:
            return frozenset(loaded)
        if path.suffix.lower() == ".json":
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                for entry in parsed:
                    if isinstance(entry, str) and entry.strip():
                        loaded.add(entry.strip().lower())
            elif isinstance(parsed, dict):
                for value in parsed.values():
                    if isinstance(value, list):
                        for entry in value:
                            if isinstance(entry, str) and entry.strip():
                                loaded.add(entry.strip().lower())
        else:
            for line in raw_text.splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    loaded.add(stripped.lower())
    except (OSError, json.JSONDecodeError):
        return frozenset(loaded)

    return frozenset(loaded)


def _clean_str(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("-", "") else text


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


class EncryptedSessionDetector:
    """Flag suspicious TLS/SSL and QUIC sessions from handshake metadata only.

    Alerts describe metadata-based indicators of potentially suspicious
    encrypted sessions and do NOT confirm malware.
    """

    rule_name = "encrypted_session_metadata_v1"

    def __init__(
        self,
        *,
        known_bad_fingerprints: Collection[str] | None = None,
        known_bad_fingerprints_path: Path | str | None = None,
        max_tracked_keys: int = 5000,
    ) -> None:
        self._known_bad = _load_known_bad_fingerprints(
            known_bad_fingerprints,
            known_bad_fingerprints_path,
        )
        self._max_tracked_keys = max(1, max_tracked_keys)
        self._seen: set[tuple[str, str, str, int, str, str, str, str]] = set()

    def reset(self) -> None:
        self._seen.clear()

    def _record_fingerprints(self, record: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
        present: dict[str, str] = {}
        matched_bad: list[str] = []
        for field in _FINGERPRINT_FIELDS:
            value = _clean_str(record.get(field))
            if value:
                present[field] = value
                if self._known_bad and value.lower() in self._known_bad:
                    matched_bad.append(f"{field}={value}")
        return present, matched_bad

    def _mark_and_check_seen(
        self,
        key: tuple[str, str, str, int, str, str, str, str],
    ) -> bool:
        if key in self._seen:
            return True
        if len(self._seen) >= self._max_tracked_keys:
            self._seen.pop()
        self._seen.add(key)
        return False

    def process_ssl(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        """Analyze a single Zeek ``ssl.log`` record using metadata only."""
        src_ip = _clean_str(record.get("id.orig_h"))
        dst_ip = _clean_str(record.get("id.resp_h"))
        if not src_ip or not dst_ip:
            return None

        src_port = _safe_int(record.get("id.orig_p"))
        dst_port = _safe_int(record.get("id.resp_p")) or 0
        version = _clean_str(record.get("version"))
        cipher = _clean_str(record.get("cipher"))
        curve = _clean_str(record.get("curve"))
        server_name = _clean_str(record.get("server_name"))
        ssl_history = _clean_str(record.get("ssl_history") or record.get("history"))
        resumed = _safe_bool(record.get("resumed"))
        established = _safe_bool(record.get("established"))
        sni_matches_cert = _safe_bool(record.get("sni_matches_cert"))

        fingerprints, matched_bad = self._record_fingerprints(record)

        score = 0.0
        evidence: list[str] = []
        indicators: list[str] = []

        version_norm = version.lower().replace(" ", "").replace("-", "")
        has_deprecated_version = False
        if version_norm in _SEVERELY_INSECURE_VERSIONS:
            has_deprecated_version = True
            score += 65.0
            indicators.append("insecure_ssl_version")
            evidence.append(f"Insecure/obsolete protocol version negotiated: {version}")
        elif version_norm in _DEPRECATED_TLS_VERSIONS:
            has_deprecated_version = True
            score += 50.0
            indicators.append("deprecated_tls_version")
            evidence.append(f"Deprecated TLS protocol version negotiated: {version} (RFC 8996)")

        cipher_lower = cipher.lower()
        weak_reasons = [
            label for token, label in _WEAK_CIPHER_TOKENS if token in cipher_lower
        ] if cipher_lower else []
        if weak_reasons:
            score += 30.0 if has_deprecated_version else 55.0
            indicators.append("weak_cipher")
            evidence.append(
                f"Weak/legacy cipher suite negotiated: {cipher} ({', '.join(weak_reasons)})"
            )

        if curve and curve.lower().startswith(_WEAK_CURVE_PREFIXES):
            score += 20.0
            indicators.append("weak_curve")
            evidence.append(f"Legacy/weak elliptic curve negotiated: {curve}")

        if sni_matches_cert is False:
            score += 50.0 if not indicators else 20.0
            indicators.append("sni_cert_mismatch")
            evidence.append("Explicit SNI-to-certificate mismatch reported by Zeek (sni_matches_cert=false)")

        if matched_bad:
            score += 80.0
            indicators.append("known_bad_fingerprint_match")
            evidence.append(
                "Matched local reference fingerprint list: " + ", ".join(matched_bad)
            )

        # Combination bonuses only — never trigger solely on missing SNI,
        # non-standard port, or failed handshake.
        if indicators and dst_port > 0 and dst_port not in _STANDARD_TLS_PORTS:
            score += 10.0
            indicators.append("non_standard_tls_port")
            evidence.append(
                f"TLS session observed on non-standard port {dst_port} alongside metadata anomaly"
            )
        if indicators and established is False:
            score += 8.0
            evidence.append(
                "Handshake did not complete (established=false) alongside metadata anomaly"
            )

        if not indicators:
            return None

        if fingerprints:
            fp_summary = ", ".join(f"{k}={v}" for k, v in fingerprints.items())
            evidence.append(f"Observed optional fingerprint metadata: {fp_summary}")

        dedup_key = (
            "TLS",
            src_ip,
            dst_ip,
            dst_port,
            version,
            cipher,
            "",
            "|".join(matched_bad),
        )
        if self._mark_and_check_seen(dedup_key):
            return None

        confidence = clamp_confidence(score)
        metadata: dict[str, Any] = {
            "protocol": "TLS",
            "src_port": src_port,
            "dst_port": dst_port,
            "version": version or None,
            "cipher": cipher or None,
            "curve": curve or None,
            "server_name": server_name or None,
            "resumed": resumed,
            "established": established,
            "ssl_history": ssl_history or None,
            "sni_matches_cert": sni_matches_cert,
            "fingerprints_available": bool(fingerprints),
            "indicators": indicators,
            "note": "Metadata-based indicator only; payload was not decrypted and malware is not confirmed.",
        }
        for fp_key in _FINGERPRINT_FIELDS:
            if fp_key in fingerprints:
                metadata[fp_key] = fingerprints[fp_key]
        if matched_bad:
            metadata["known_bad_fingerprint_match"] = matched_bad

        primary_summary = ", ".join(indicators)
        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=_clean_str(record.get("uid")) or f"ssl:{src_ip}->{dst_ip}:{dst_port}",
            threat_class="Encrypted Session Anomaly",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=src_ip,
            destination_ip=dst_ip,
            evidence=tuple(evidence),
            description=(
                f"Possible malware-related encrypted-session indicator (TLS metadata only; not confirmed malware) "
                f"between {src_ip} and {dst_ip}:{dst_port} [{primary_summary}]."
            ),
            rule_name=self.rule_name,
            metadata=metadata,
        )

    def process_quic(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        """Analyze a single Zeek ``quic.log`` record using metadata only."""
        src_ip = _clean_str(record.get("id.orig_h"))
        dst_ip = _clean_str(record.get("id.resp_h"))
        if not src_ip or not dst_ip:
            return None

        src_port = _safe_int(record.get("id.orig_p"))
        dst_port = _safe_int(record.get("id.resp_p")) or 0
        version = _clean_str(record.get("version"))
        server_name = _clean_str(record.get("server_name"))
        client_protocol = _clean_str(record.get("client_protocol"))
        history = _clean_str(record.get("history"))

        fingerprints, matched_bad = self._record_fingerprints(record)

        score = 0.0
        evidence: list[str] = []
        indicators: list[str] = []

        version_lower = version.lower()
        if version:
            if _LEGACY_QUIC_VERSION_RE.match(version_lower):
                score += 50.0
                indicators.append("legacy_draft_quic_version")
                evidence.append(f"Legacy/draft QUIC version observed: {version}")
            elif version_lower not in _STANDARD_QUIC_VERSIONS:
                score += 55.0
                indicators.append("unrecognized_quic_version")
                evidence.append(f"Unfamiliar or non-standard QUIC version observed: {version}")

        proto_lower = client_protocol.lower()
        if proto_lower and not proto_lower.startswith(_STANDARD_QUIC_PROTO_PREFIXES):
            if indicators:
                score += 20.0
            else:
                score += 50.0
            indicators.append("unusual_quic_client_protocol")
            evidence.append(f"Unusual QUIC ALPN/client_protocol indicator: {client_protocol}")

        if matched_bad:
            score += 80.0
            indicators.append("known_bad_fingerprint_match")
            evidence.append(
                "Matched local reference fingerprint list: " + ", ".join(matched_bad)
            )

        if indicators and dst_port > 0 and dst_port not in _STANDARD_TLS_PORTS:
            score += 10.0
            indicators.append("non_standard_quic_port")
            evidence.append(
                f"QUIC session observed on non-standard UDP port {dst_port} alongside metadata anomaly"
            )

        if not indicators:
            return None

        if history:
            evidence.append(f"QUIC handshake history observed: {history}")
        if fingerprints:
            fp_summary = ", ".join(f"{k}={v}" for k, v in fingerprints.items())
            evidence.append(f"Observed optional fingerprint metadata: {fp_summary}")

        dedup_key = (
            "QUIC",
            src_ip,
            dst_ip,
            dst_port,
            version,
            "",
            client_protocol,
            "|".join(matched_bad),
        )
        if self._mark_and_check_seen(dedup_key):
            return None

        confidence = clamp_confidence(score)
        metadata: dict[str, Any] = {
            "protocol": "QUIC",
            "src_port": src_port,
            "dst_port": dst_port,
            "version": version or None,
            "server_name": server_name or None,
            "client_protocol": client_protocol or None,
            "history": history or None,
            "fingerprints_available": bool(fingerprints),
            "indicators": indicators,
            "note": "Metadata-based indicator only; payload was not decrypted and malware is not confirmed.",
        }
        for fp_key in _FINGERPRINT_FIELDS:
            if fp_key in fingerprints:
                metadata[fp_key] = fingerprints[fp_key]
        if matched_bad:
            metadata["known_bad_fingerprint_match"] = matched_bad

        primary_summary = ", ".join(indicators)
        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=_clean_str(record.get("uid")) or f"quic:{src_ip}->{dst_ip}:{dst_port}",
            threat_class="Encrypted Session Anomaly",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=src_ip,
            destination_ip=dst_ip,
            evidence=tuple(evidence),
            description=(
                f"Possible malware-related encrypted-session indicator (QUIC metadata only; not confirmed malware) "
                f"between {src_ip} and {dst_ip}:{dst_port} [{primary_summary}]."
            ),
            rule_name=self.rule_name,
            metadata=metadata,
        )
