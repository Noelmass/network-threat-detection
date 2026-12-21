"""Standardized alert schema and shared helpers for heuristic detectors."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid

VALID_THREAT_CLASSES: tuple[str, ...] = (
    "DDoS",
    "Botnet C2 Beaconing",
    "DGA Domain",
    "Port Scanning",
    "Encrypted Session Anomaly",
    "Data Exfiltration Anomaly",
)

VALID_SEVERITIES: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH")

# Unidirectional / unsuccessful TCP connection states commonly reported by Zeek.
UNSUCCESSFUL_CONN_STATES: frozenset[str] = frozenset(
    {"S0", "REJ", "RSTO", "RSTR", "SH", "SHR", "RSTOS0", "RSTRH"}
)


def epoch_to_utc_iso(epoch_seconds: float) -> str:
    """Convert a Unix epoch timestamp to an ISO-8601 UTC string."""
    try:
        return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return datetime.now(timezone.utc).isoformat()


def clamp_confidence(score: float) -> int:
    """Clamp a heuristic score to an integer in [0, 100]."""
    return int(round(max(0.0, min(100.0, score))))


def severity_from_score(confidence_score: int) -> str:
    """Map a heuristic confidence score (0-100) to LOW / MEDIUM / HIGH."""
    if confidence_score >= 75:
        return "HIGH"
    if confidence_score >= 50:
        return "MEDIUM"
    return "LOW"


def make_alert_id() -> str:
    """Generate a compact unique alert identifier."""
    return uuid.uuid4().hex[:12]


@dataclass(frozen=True)
class Alert:
    """Standardized security alert emitted by any approved detector.

    ``confidence_score`` is a heuristic score in ``[0, 100]`` — it does NOT
    represent a calibrated machine-learning probability.
    """

    alert_id: str
    timestamp: str
    flow_id: str
    threat_class: str
    severity: str
    confidence_score: int
    source_ip: str
    destination_ip: str
    evidence: tuple[str, ...]
    description: str
    rule_name: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize alert into a JSON-compatible dictionary."""
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "flow_id": self.flow_id,
            "threat_class": self.threat_class,
            "severity": self.severity,
            "confidence_score": self.confidence_score,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "evidence": list(self.evidence),
            "description": self.description,
            "rule_name": self.rule_name,
            "metadata": dict(self.metadata),
        }
