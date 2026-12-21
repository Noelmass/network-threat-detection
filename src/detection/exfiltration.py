"""Heuristic flow-volume asymmetry / data exfiltration anomaly detector.

Uses Zeek ``conn.log`` metadata only. In unidirectional IP captures, missing
reverse-direction byte counts are treated as UNKNOWN (never coerced to zero or
turned into infinite ratios). Outbound direction is claimed only when established
via Zeek ``local_orig``/``local_resp`` or optional configured internal CIDRs.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import ipaddress
from typing import Any

from src.detection.models import (
    Alert,
    clamp_confidence,
    epoch_to_utc_iso,
    make_alert_id,
    severity_from_score,
)

_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value >= 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped or stripped == "-":
            return None
        try:
            parsed = int(stripped)
            return parsed if parsed >= 0 else None
        except ValueError:
            return None
    return None


def _parse_optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
        return parsed if parsed >= 0.0 else None
    except (TypeError, ValueError):
        return None


def _parse_optional_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _parse_networks(networks: Sequence[str] | None) -> tuple[_IPNetwork, ...]:
    if not networks:
        return ()
    parsed: list[_IPNetwork] = []
    for entry in networks:
        try:
            parsed.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            continue
    return tuple(parsed)


def _ip_in_networks(ip_text: str, networks: tuple[_IPNetwork, ...]) -> bool | None:
    if not networks:
        return None
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    return any(addr in net for net in networks)


@dataclass
class _PairWindowState:
    flow_count: int = 0
    high_volume_flow_count: int = 0
    orig_bytes_observed: int = 0
    resp_bytes_observed: int = 0
    orig_bytes_unknown_count: int = 0
    resp_bytes_unknown_count: int = 0
    orig_pkts_observed: int = 0
    resp_pkts_observed: int = 0
    both_directions_flow_count: int = 0
    paired_orig_bytes: int = 0
    paired_resp_bytes: int = 0
    max_flow_orig_bytes: int = 0
    total_duration: float = 0.0
    sample_flow_id: str = ""
    last_dst_port: int = 0
    last_proto: str = ""
    last_service: str = ""


class ExfiltrationDetector:
    """Detect suspicious high-volume asymmetric transfers per (src, dst) window.

    Default thresholds are informed by observed CTU Botnet 42 ``conn.log``
    statistics (p99 orig_bytes ≈ 3.4 KB, p99 orig/resp ratio ≈ 3.0) and require
    multiple supporting indicators before generating an alert.
    """

    rule_name = "exfiltration_asymmetry_v1"

    def __init__(
        self,
        *,
        window_seconds: float = 300.0,
        single_flow_byte_threshold: int = 100_000,
        window_total_byte_threshold: int = 300_000,
        min_asymmetry_ratio: float = 10.0,
        min_repeated_flows: int = 2,
        score_threshold: float = 55.0,
        internal_networks: Sequence[str] | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.single_flow_byte_threshold = single_flow_byte_threshold
        self.window_total_byte_threshold = window_total_byte_threshold
        self.min_asymmetry_ratio = min_asymmetry_ratio
        self.min_repeated_flows = min_repeated_flows
        self.score_threshold = score_threshold
        self._internal_networks = _parse_networks(internal_networks)
        self._windows: dict[tuple[str, str, int], _PairWindowState] = {}
        self._alerted_windows: set[tuple[str, str, int]] = set()
        self._max_tracked_windows = 2000

    def reset(self) -> None:
        self._windows.clear()
        self._alerted_windows.clear()

    def _classify_direction(
        self,
        src_ip: str,
        dst_ip: str,
        local_orig: bool | None,
        local_resp: bool | None,
    ) -> tuple[str, str]:
        """Classify transfer direction without assuming unknown IPs are local."""
        orig_local: bool | None = None
        resp_local: bool | None = None
        basis = "none"

        if local_orig is True or local_resp is True:
            orig_local = bool(local_orig)
            resp_local = bool(local_resp)
            basis = "zeek_local_flags"
        elif self._internal_networks:
            orig_local = _ip_in_networks(src_ip, self._internal_networks)
            resp_local = _ip_in_networks(dst_ip, self._internal_networks)
            if orig_local is not None and resp_local is not None:
                basis = "configured_internal_networks"

        if orig_local is True and resp_local is False:
            return "outbound", basis
        if orig_local is False and resp_local is True:
            return "inbound", basis
        if orig_local is True and resp_local is True:
            return "internal", basis
        return "unknown", basis

    def process_conn(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        src_ip = str(record.get("id.orig_h") or "").strip()
        dst_ip = str(record.get("id.resp_h") or "").strip()
        if not src_ip or not dst_ip:
            return None

        bucket = int(timestamp // self.window_seconds)
        key = (src_ip, dst_ip, bucket)
        if key in self._alerted_windows:
            return None

        orig_bytes = _parse_optional_int(record.get("orig_bytes"))
        resp_bytes = _parse_optional_int(record.get("resp_bytes"))
        orig_pkts = _parse_optional_int(record.get("orig_pkts"))
        resp_pkts = _parse_optional_int(record.get("resp_pkts"))
        duration = _parse_optional_float(record.get("duration"))
        local_orig = _parse_optional_bool(record.get("local_orig"))
        local_resp = _parse_optional_bool(record.get("local_resp"))
        dst_port = _parse_optional_int(record.get("id.resp_p")) or 0

        state = self._windows.get(key)
        if state is None:
            if len(self._windows) >= self._max_tracked_windows:
                self._prune_old_windows(bucket - 2)
            state = _PairWindowState(
                sample_flow_id=str(record.get("uid") or f"exfil:{src_ip}->{dst_ip}:{bucket}")
            )
            self._windows[key] = state

        state.flow_count += 1
        state.last_dst_port = dst_port
        state.last_proto = str(record.get("proto") or "")
        state.last_service = str(record.get("service") or "")
        if duration is not None:
            state.total_duration += duration
        if orig_pkts is not None:
            state.orig_pkts_observed += orig_pkts
        if resp_pkts is not None:
            state.resp_pkts_observed += resp_pkts

        if orig_bytes is None:
            state.orig_bytes_unknown_count += 1
        else:
            state.orig_bytes_observed += orig_bytes
            if orig_bytes > state.max_flow_orig_bytes:
                state.max_flow_orig_bytes = orig_bytes
            if orig_bytes >= self.single_flow_byte_threshold:
                state.high_volume_flow_count += 1

        if resp_bytes is None:
            state.resp_bytes_unknown_count += 1
        else:
            state.resp_bytes_observed += resp_bytes

        if orig_bytes is not None and resp_bytes is not None:
            state.both_directions_flow_count += 1
            state.paired_orig_bytes += orig_bytes
            state.paired_resp_bytes += resp_bytes

        # Require observable originator bytes meeting either single-flow or window threshold.
        large_single_flow = state.max_flow_orig_bytes >= self.single_flow_byte_threshold
        large_window_total = state.orig_bytes_observed >= self.window_total_byte_threshold
        if not (large_single_flow or large_window_total):
            return None

        # Determine directional byte ratio safely (no None -> 0 coercion, no divide-by-zero).
        byte_ratio: float | None = None
        if state.both_directions_flow_count == 0 or state.paired_orig_bytes == 0:
            ratio_status = "unknown_missing_bytes"
        elif state.paired_resp_bytes > 0:
            byte_ratio = state.paired_orig_bytes / state.paired_resp_bytes
            ratio_status = "calculated"
        elif state.resp_pkts_observed > 0:
            ratio_status = "undefined_zero_resp_with_acks"
        else:
            ratio_status = "unknown_unidirectional_no_resp_pkts"

        # If both directions are observable and transfer is balanced or inbound-heavy,
        # do not treat it as upload/exfiltration asymmetry.
        if ratio_status == "calculated" and byte_ratio is not None and byte_ratio < 1.0:
            return None

        direction, direction_basis = self._classify_direction(
            src_ip, dst_ip, local_orig, local_resp
        )
        if direction == "inbound":
            return None

        score = 0.0
        evidence: list[str] = []
        indicators: list[str] = []

        if large_single_flow:
            score += 25.0
            indicators.append("large_single_flow")
            evidence.append(
                f"Single flow orig_bytes reached {state.max_flow_orig_bytes:,} bytes "
                f"(threshold: {self.single_flow_byte_threshold:,} bytes)"
            )

        if large_window_total:
            score += 25.0
            indicators.append("large_window_volume")
            evidence.append(
                f"Aggregated observed orig_bytes reached {state.orig_bytes_observed:,} bytes "
                f"within {self.window_seconds:.0f}s window (threshold: {self.window_total_byte_threshold:,} bytes)"
            )

        if state.high_volume_flow_count >= self.min_repeated_flows:
            score += 20.0
            indicators.append("repeated_high_volume_transfers")
            evidence.append(
                f"{state.high_volume_flow_count} repeated high-volume transfers to {dst_ip} "
                f"within {self.window_seconds:.0f}s window (threshold: {self.min_repeated_flows})"
            )

        if ratio_status == "calculated" and byte_ratio is not None:
            if byte_ratio >= self.min_asymmetry_ratio:
                score += 30.0
                indicators.append("high_byte_asymmetry")
                evidence.append(
                    f"High directional byte ratio (orig/resp): {byte_ratio:.2f}:1 "
                    f"({state.paired_orig_bytes:,} vs {state.paired_resp_bytes:,} bytes; "
                    f"threshold: {self.min_asymmetry_ratio:.1f}:1)"
                )
        elif ratio_status == "undefined_zero_resp_with_acks":
            evidence.append(
                "resp_bytes observed as 0 with reverse packets present; ratio undefined (no divide-by-zero)"
            )
        elif ratio_status == "unknown_unidirectional_no_resp_pkts":
            evidence.append(
                "No reverse packets observed; reverse direction treated as unknown (unidirectional capture limitation)"
            )
        else:
            evidence.append(
                "Reverse-direction bytes missing/omitted on one or more flows; ratio marked unknown (not assumed zero)"
            )

        if direction == "outbound":
            score += 10.0
            evidence.append(f"Direction classified as outbound ({direction_basis})")
        elif direction == "internal":
            evidence.append(f"Direction classified as internal ({direction_basis})")
        else:
            evidence.append(
                "Direction could not be established (local_orig/local_resp not set); "
                "reported as flow-volume asymmetry rather than confirmed outbound exfiltration"
            )

        # Require multiple supporting indicators (score >= score_threshold).
        if score < self.score_threshold or len(indicators) < 2:
            return None

        self._alerted_windows.add(key)
        confidence = clamp_confidence(score)
        ratio_display = (
            f"{byte_ratio:.2f}:1"
            if byte_ratio is not None
            else f"unknown ({ratio_status})"
        )
        summary_label = (
            "Potential outbound data exfiltration anomaly"
            if direction == "outbound"
            else "Potential flow-volume asymmetry anomaly (direction unknown)"
        )

        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=state.sample_flow_id,
            threat_class="Data Exfiltration Anomaly",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=src_ip,
            destination_ip=dst_ip,
            evidence=tuple(evidence),
            description=(
                f"{summary_label} from {src_ip} to {dst_ip}:{dst_port}: "
                f"{state.orig_bytes_observed:,} orig bytes observed in {self.window_seconds:.0f}s "
                f"({state.flow_count} flow(s), ratio={ratio_display})."
            ),
            rule_name=self.rule_name,
            metadata={
                "window_seconds": self.window_seconds,
                "flow_count": state.flow_count,
                "high_volume_flow_count": state.high_volume_flow_count,
                "orig_bytes_observed": state.orig_bytes_observed,
                "resp_bytes_observed": (
                    state.resp_bytes_observed
                    if state.resp_bytes_unknown_count < state.flow_count
                    else None
                ),
                "orig_bytes_unknown_count": state.orig_bytes_unknown_count,
                "resp_bytes_unknown_count": state.resp_bytes_unknown_count,
                "max_flow_orig_bytes": state.max_flow_orig_bytes,
                "byte_ratio": round(byte_ratio, 2) if byte_ratio is not None else None,
                "ratio_status": ratio_status,
                "direction_classification": direction,
                "direction_basis": direction_basis,
                "dst_port": dst_port,
                "proto": state.last_proto or None,
                "service": state.last_service or None,
                "duration_seconds": round(state.total_duration, 2),
                "orig_pkts": state.orig_pkts_observed,
                "resp_pkts": state.resp_pkts_observed,
                "indicators": indicators,
            },
        )

    def _prune_old_windows(self, min_bucket: int) -> None:
        stale = [k for k in self._windows if k[2] < min_bucket]
        for key in stale:
            del self._windows[key]
