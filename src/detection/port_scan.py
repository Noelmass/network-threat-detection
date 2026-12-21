"""Heuristic vertical/horizontal port scanning detector for Zeek conn events."""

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
class _SourceWindowState:
    unique_ports: set[int] = field(default_factory=set)
    unique_hosts: set[str] = field(default_factory=set)
    unsuccessful_count: int = 0
    total_connections: int = 0
    sample_flow_id: str = ""
    last_dst_ip: str = ""
    state_counts: dict[str, int] = field(default_factory=dict)


class PortScanDetector:
    """Detect source IPs fanning out across many ports or destination hosts."""

    rule_name = "port_scan_fanout_v1"

    def __init__(
        self,
        *,
        window_seconds: float = 60.0,
        unique_port_threshold: int = 15,
        unique_host_threshold: int = 25,
        unsuccessful_threshold: int = 10,
    ) -> None:
        self.window_seconds = window_seconds
        self.unique_port_threshold = unique_port_threshold
        self.unique_host_threshold = unique_host_threshold
        self.unsuccessful_threshold = unsuccessful_threshold
        self._windows: dict[tuple[str, int], _SourceWindowState] = {}
        self._alerted_windows: set[tuple[str, int]] = set()
        self._max_tracked_windows = 2000

    def reset(self) -> None:
        self._windows.clear()
        self._alerted_windows.clear()

    def process_conn(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        src_ip = str(record.get("id.orig_h") or "").strip()
        dst_ip = str(record.get("id.resp_h") or "").strip()
        if not src_ip or not dst_ip:
            return None

        try:
            dst_port = int(record.get("id.resp_p") or 0)
        except (TypeError, ValueError):
            dst_port = 0

        bucket = int(timestamp // self.window_seconds)
        key = (src_ip, bucket)
        if key in self._alerted_windows:
            return None

        state = self._windows.get(key)
        if state is None:
            if len(self._windows) >= self._max_tracked_windows:
                self._prune_old_windows(bucket - 2)
            state = _SourceWindowState(sample_flow_id=str(record.get("uid") or f"scan:{src_ip}:{bucket}"))
            self._windows[key] = state

        conn_state = str(record.get("conn_state") or "UNKNOWN")
        state.total_connections += 1
        state.last_dst_ip = dst_ip
        state.unique_hosts.add(dst_ip)
        if dst_port > 0:
            state.unique_ports.add(dst_port)
        if conn_state in UNSUCCESSFUL_CONN_STATES:
            state.unsuccessful_count += 1
        state.state_counts[conn_state] = state.state_counts.get(conn_state, 0) + 1

        port_count = len(state.unique_ports)
        host_count = len(state.unique_hosts)
        port_scan = port_count >= self.unique_port_threshold
        host_scan = host_count >= self.unique_host_threshold

        if not (port_scan or host_scan):
            return None

        score = 45.0
        evidence: list[str] = []
        if port_scan:
            score += min(25.0, (port_count - self.unique_port_threshold) * 1.2 + 10.0)
            evidence.append(
                f"Contacted {port_count} unique destination ports in {self.window_seconds:.0f}s "
                f"(threshold: {self.unique_port_threshold})"
            )
        if host_scan:
            score += min(25.0, (host_count - self.unique_host_threshold) * 0.5 + 10.0)
            evidence.append(
                f"Contacted {host_count} unique destination hosts in {self.window_seconds:.0f}s "
                f"(threshold: {self.unique_host_threshold})"
            )
        if state.unsuccessful_count >= self.unsuccessful_threshold:
            score += 15.0
            ratio = state.unsuccessful_count / state.total_connections
            evidence.append(
                f"{state.unsuccessful_count}/{state.total_connections} ({ratio:.0%}) "
                "connections unsuccessful/incomplete"
            )
        else:
            evidence.append(
                f"Observed {state.total_connections} total connection attempts in window"
            )

        self._alerted_windows.add(key)
        confidence = clamp_confidence(score)
        scan_kind = "vertical & horizontal" if (port_scan and host_scan) else (
            "vertical port" if port_scan else "horizontal host"
        )
        dst_display = (
            f"Multiple ({host_count} hosts)" if host_count > 1 else state.last_dst_ip
        )
        sample_ports = sorted(state.unique_ports)[:15]
        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=state.sample_flow_id,
            threat_class="Port Scanning",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=src_ip,
            destination_ip=dst_display,
            evidence=tuple(evidence),
            description=(
                f"Potential {scan_kind} scan from {src_ip}: "
                f"{port_count} unique ports, {host_count} unique hosts, "
                f"{state.unsuccessful_count} unsuccessful attempts in {self.window_seconds:.0f}s."
            ),
            rule_name=self.rule_name,
            metadata={
                "window_seconds": self.window_seconds,
                "scan_type": scan_kind,
                "unique_port_count": port_count,
                "unique_host_count": host_count,
                "total_connections": state.total_connections,
                "unsuccessful_count": state.unsuccessful_count,
                "sample_ports": sample_ports,
                "conn_state_counts": dict(state.state_counts),
            },
        )

    def _prune_old_windows(self, min_bucket: int) -> None:
        stale = [k for k in self._windows if k[1] < min_bucket]
        for key in stale:
            del self._windows[key]
