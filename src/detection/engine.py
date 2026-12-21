"""Unified detection engine running exactly the four approved detectors."""

from __future__ import annotations

from src.detection.beaconing import BeaconingDetector
from src.detection.ddos import DDoSDetector
from src.detection.dga import DGADetector
from src.detection.models import Alert
from src.detection.port_scan import PortScanDetector
from src.ingestion.zeek_runner import ZeekEvent


class DetectionEngine:
    """Route incremental Zeek conn/dns events through the four approved detectors."""

    def __init__(self) -> None:
        self.ddos = DDoSDetector()
        self.beaconing = BeaconingDetector()
        self.dga = DGADetector()
        self.port_scan = PortScanDetector()

    def reset(self) -> None:
        """Clear stateful sliding windows before starting a new replay."""
        self.ddos.reset()
        self.beaconing.reset()
        self.dga.reset()
        self.port_scan.reset()

    def process_event(self, event: ZeekEvent) -> list[Alert]:
        """Process a single Zeek event and return any newly triggered alerts."""
        alerts: list[Alert] = []
        if event.event_type == "conn":
            for detector in (self.ddos, self.beaconing, self.port_scan):
                alert = detector.process_conn(event.record, event.timestamp)
                if alert is not None:
                    alerts.append(alert)
        elif event.event_type == "dns":
            alert = self.dga.process_dns(event.record, event.timestamp)
            if alert is not None:
                alerts.append(alert)
        return alerts
