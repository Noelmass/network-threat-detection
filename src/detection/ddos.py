"""Heuristic DDoS detector operating on fixed time windows of Zeek conn events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.detection.models import (
    Alert,
    UNSUCCESSFUL_CONN_STATES,
    clamp_confidence,
    epoch_to_utc_iso,
    make_alert_id,
    severity_from_score,
)


@dataclass
class _DestinationWindowState:
    connection_count: int = 0
    total_packets: int = 0
    total_bytes: int = 0
    unsuccessful_count: int = 0
    distinct_sources: set[str] = field(default_factory=set)
    sample_flow_id: str = ""
    last_timestamp: float = 0.0
    last_proto: str = ""


class DDoSDetector:
    """Detect high-rate flooding patterns toward a single destination IP."""

    rule_name = "ddos_window_threshold_v1"

    def __init__(
        self,
        *,
        window_seconds: float = 10.0,
        conn_count_threshold: int = 60,
        packet_threshold: int = 300,
        byte_threshold: int = 200_000,
        distinct_source_threshold: int = 10,
        incomplete_ratio_threshold: float = 0.70,
    ) -> None:
        self.window_seconds = window_seconds
        self.conn_count_threshold = conn_count_threshold
        self.packet_threshold = packet_threshold
        self.byte_threshold = byte_threshold
        self.distinct_source_threshold = distinct_source_threshold
        self.incomplete_ratio_threshold = incomplete_ratio_threshold
        self._windows: dict[tuple[str, int], _DestinationWindowState] = {}
        self._alerted_windows: set[tuple[str, int]] = set()
        self._max_tracked_windows = 2000

    def reset(self) -> None:
        self._windows.clear()
        self._alerted_windows.clear()

    def process_conn(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        dst_ip = str(record.get("id.resp_h") or "").strip()
        src_ip = str(record.get("id.orig_h") or "").strip()
        if not dst_ip:
            return None

        bucket = int(timestamp // self.window_seconds)
        key = (dst_ip, bucket)
        if key in self._alerted_windows:
            return None

        state = self._windows.get(key)
        if state is None:
            if len(self._windows) >= self._max_tracked_windows:
                self._prune_old_windows(bucket - 2)
            state = _DestinationWindowState(sample_flow_id=str(record.get("uid") or f"dst:{dst_ip}:{bucket}"))
            self._windows[key] = state

        orig_pkts = int(record.get("orig_pkts") or 0)
        resp_pkts = int(record.get("resp_pkts") or 0)
        orig_ip_bytes = int(record.get("orig_ip_bytes") or record.get("orig_bytes") or 0)
        resp_ip_bytes = int(record.get("resp_ip_bytes") or record.get("resp_bytes") or 0)
        conn_state = str(record.get("conn_state") or "")

        state.connection_count += 1
        state.total_packets += orig_pkts + resp_pkts
        state.total_bytes += orig_ip_bytes + resp_ip_bytes
        if conn_state in UNSUCCESSFUL_CONN_STATES:
            state.unsuccessful_count += 1
        if src_ip:
            state.distinct_sources.add(src_ip)
        state.last_timestamp = timestamp
        state.last_proto = str(record.get("proto") or "")

        if state.connection_count < self.conn_count_threshold:
            return None

        distinct_srcs = len(state.distinct_sources)
        incomplete_ratio = (
            state.unsuccessful_count / state.connection_count
            if state.connection_count
            else 0.0
        )

        score = 30.0
        evidence: list[str] = [
            f"{state.connection_count} connections to {dst_ip} within {self.window_seconds:.0f}s window "
            f"(threshold: {self.conn_count_threshold})"
        ]

        has_flood_signal = False
        if distinct_srcs >= self.distinct_source_threshold:
            score += 30.0
            has_flood_signal = True
            evidence.append(
                f"{distinct_srcs} distinct source IPs targeting {dst_ip} "
                f"(threshold: {self.distinct_source_threshold})"
            )
        if state.total_packets >= self.packet_threshold:
            score += 20.0
            has_flood_signal = True
            evidence.append(
                f"High packet volume: {state.total_packets} packets "
                f"(threshold: {self.packet_threshold})"
            )
        if state.total_bytes >= self.byte_threshold:
            score += 10.0
            has_flood_signal = True
            evidence.append(
                f"High byte volume: {state.total_bytes} bytes "
                f"(threshold: {self.byte_threshold})"
            )
        if incomplete_ratio >= self.incomplete_ratio_threshold:
            score += 20.0
            has_flood_signal = True
            evidence.append(
                f"High incomplete/unsuccessful ratio: {incomplete_ratio:.0%} "
                f"({state.unsuccessful_count}/{state.connection_count} connections)"
            )

        if not has_flood_signal:
            return None

        self._alerted_windows.add(key)
        confidence = clamp_confidence(score)
        source_display = f"Multiple ({distinct_srcs} IPs)" if distinct_srcs > 1 else (
            next(iter(state.distinct_sources), "unknown")
        )
        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=state.sample_flow_id,
            threat_class="DDoS",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=source_display,
            destination_ip=dst_ip,
            evidence=tuple(evidence),
            description=(
                f"Potential flooding/DDoS traffic toward {dst_ip}: "
                f"{state.connection_count} connections from {distinct_srcs} source(s) "
                f"in a {self.window_seconds:.0f}s window."
            ),
            rule_name=self.rule_name,
            metadata={
                "window_seconds": self.window_seconds,
                "connection_count": state.connection_count,
                "distinct_source_count": distinct_srcs,
                "total_packets": state.total_packets,
                "total_bytes": state.total_bytes,
                "unsuccessful_count": state.unsuccessful_count,
                "incomplete_ratio": round(incomplete_ratio, 3),
                "last_proto": state.last_proto,
            },
        )

    def _prune_old_windows(self, min_bucket: int) -> None:
        stale = [k for k in self._windows if k[1] < min_bucket]
        for key in stale:
            del self._windows[key]
