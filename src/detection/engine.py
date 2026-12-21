"""Unified detection engine running the six approved heuristic detectors."""

from __future__ import annotations

from src.detection.beaconing import BeaconingDetector
from src.detection.ddos import DDoSDetector
from src.detection.dga import DGADetector
from src.detection.encrypted_session import EncryptedSessionDetector
from src.detection.exfiltration import ExfiltrationDetector
from src.detection.models import Alert
from src.detection.port_scan import PortScanDetector
from src.ingestion.zeek_runner import ZeekEvent


class DetectionEngine:
    """Route incremental Zeek conn/dns/ssl/quic events through six detectors."""

    def __init__(self) -> None:
        self.ddos = DDoSDetector()
        self.beaconing = BeaconingDetector()
        self.dga = DGADetector()
        self.port_scan = PortScanDetector()
        self.encrypted_session = EncryptedSessionDetector()
        self.exfiltration = ExfiltrationDetector()

    def reset(self) -> None:
        """Clear stateful sliding windows before starting a new replay."""
        self.ddos.reset()
        self.beaconing.reset()
        self.dga.reset()
        self.port_scan.reset()
        self.encrypted_session.reset()
        self.exfiltration.reset()

    def process_event(self, event: ZeekEvent) -> list[Alert]:
        """Process a single Zeek event and return any newly triggered alerts."""
        alerts: list[Alert] = []
        if event.event_type == "conn":
            for detector in (self.ddos, self.beaconing, self.port_scan, self.exfiltration):
                alert = detector.process_conn(event.record, event.timestamp)
                if alert is not None:
                    alerts.append(alert)
        elif event.event_type == "dns":
            alert = self.dga.process_dns(event.record, event.timestamp)
            if alert is not None:
                alerts.append(alert)
        elif event.event_type == "ssl":
            alert = self.encrypted_session.process_ssl(event.record, event.timestamp)
            if alert is not None:
                alerts.append(alert)
        elif event.event_type == "quic":
            alert = self.encrypted_session.process_quic(event.record, event.timestamp)
            if alert is not None:
                alerts.append(alert)
        return alerts
