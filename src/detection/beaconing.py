"""Heuristic Botnet C2 beaconing detector based on interval regularity."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import statistics
from typing import Any

from src.detection.models import (
    Alert,
    clamp_confidence,
    epoch_to_utc_iso,
    make_alert_id,
    severity_from_score,
)


@dataclass
class _PairState:
    timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=25))
    sample_flow_id: str = ""
    last_alert_count: int = 0
    total_observations: int = 0


class BeaconingDetector:
    """Flag repeated, low-variance periodic connections per (src, dst, port, proto).

    Periodic connections are an indicator only and do NOT by themselves prove
    the presence of a botnet (legitimate services such as UPnP/NTP/healthchecks
    can also be periodic).
    """

    rule_name = "periodic_beaconing_cv_v1"

    def __init__(
        self,
        *,
        min_observations: int = 6,
        min_interval_seconds: float = 1.0,
        max_interval_seconds: float = 3600.0,
        max_cv: float = 0.25,
        cooldown_observations: int = 12,
    ) -> None:
        self.min_observations = min_observations
        self.min_interval_seconds = min_interval_seconds
        self.max_interval_seconds = max_interval_seconds
        self.max_cv = max_cv
        self.cooldown_observations = cooldown_observations
        self._pairs: dict[tuple[str, str, int, str], _PairState] = {}
        self._src_destinations: dict[str, set[str]] = {}
        self._max_pairs = 5000

    def reset(self) -> None:
        self._pairs.clear()
        self._src_destinations.clear()

    def process_conn(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        src_ip = str(record.get("id.orig_h") or "").strip()
        dst_ip = str(record.get("id.resp_h") or "").strip()
        proto = str(record.get("proto") or "").strip().lower()
        try:
            dst_port = int(record.get("id.resp_p") or 0)
        except (TypeError, ValueError):
            return None

        if not src_ip or not dst_ip or dst_port == 0:
            return None

        self._src_destinations.setdefault(src_ip, set()).add(dst_ip)
        key = (src_ip, dst_ip, dst_port, proto)
        state = self._pairs.get(key)
        if state is None:
            if len(self._pairs) >= self._max_pairs:
                # Drop oldest inserted key to keep memory bounded during long replays.
                oldest_key = next(iter(self._pairs))
                del self._pairs[oldest_key]
            state = _PairState(sample_flow_id=str(record.get("uid") or f"beacon:{src_ip}->{dst_ip}:{dst_port}"))
            self._pairs[key] = state

        state.timestamps.append(timestamp)
        state.total_observations += 1

        if state.total_observations < self.min_observations:
            return None
        if (
            state.last_alert_count > 0
            and state.total_observations - state.last_alert_count < self.cooldown_observations
        ):
            return None

        ordered = sorted(state.timestamps)
        intervals = [
            b - a for a, b in zip(ordered, ordered[1:]) if (b - a) >= 0.05
        ]
        if len(intervals) < self.min_observations - 1:
            return None

        mean_gap = statistics.mean(intervals)
        if mean_gap < self.min_interval_seconds or mean_gap > self.max_interval_seconds:
            return None

        stdev_gap = statistics.stdev(intervals) if len(intervals) > 1 else 0.0
        cv = stdev_gap / mean_gap if mean_gap > 0 else 1.0
        if cv > self.max_cv:
            return None

        state.last_alert_count = state.total_observations
        regularity = max(0.0, 1.0 - (cv / max(self.max_cv, 0.01)))
        obs_bonus = min(15.0, (state.total_observations - self.min_observations) * 2.0)
        score = 50.0 + (35.0 * regularity) + obs_bonus
        confidence = clamp_confidence(score)
        unique_dsts = len(self._src_destinations.get(src_ip, ()))
        service = str(record.get("service") or "").strip() or proto or "unknown"

        evidence = (
            f"{state.total_observations} repeated {proto.upper()}/{dst_port} connections from {src_ip} to {dst_ip}",
            f"Mean inter-arrival interval: {mean_gap:.2f}s (stdev: {stdev_gap:.2f}s)",
            f"Interval coefficient of variation (CV): {cv:.3f} (threshold <= {self.max_cv:.2f})",
            f"Source contacted {unique_dsts} distinct destination(s) observed so far (note: periodicity alone does not prove botnet activity)",
        )
        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=str(record.get("uid") or state.sample_flow_id),
            threat_class="Botnet C2 Beaconing",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=src_ip,
            destination_ip=dst_ip,
            evidence=evidence,
            description=(
                f"Periodic connection pattern detected from {src_ip} to {dst_ip}:{dst_port} "
                f"({proto.upper()}) every ~{mean_gap:.1f}s (CV={cv:.3f}, n={state.total_observations}). "
                "Requires analyst review — periodic traffic does not prove botnet activity."
            ),
            rule_name=self.rule_name,
            metadata={
                "dst_port": dst_port,
                "proto": proto,
                "service": service,
                "observations": state.total_observations,
                "mean_interval_seconds": round(mean_gap, 3),
                "stdev_interval_seconds": round(stdev_gap, 3),
                "cv": round(cv, 4),
                "source_distinct_destinations": unique_dsts,
            },
        )
