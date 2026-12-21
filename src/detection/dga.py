"""Heuristic DGA domain detector for Zeek dns.log events.

Uses interpretable lexical heuristics (length, Shannon entropy, digit ratio,
vowel ratio, consonant runs) — no machine-learning classifier is trained.
DNS tunnelling detection is explicitly out of scope.
"""

from __future__ import annotations

from collections import Counter
import math
import re
from typing import Any

from src.detection.models import (
    Alert,
    clamp_confidence,
    epoch_to_utc_iso,
    make_alert_id,
    severity_from_score,
)

_CONSONANT_RUN_RE = re.compile(r"[bcdfghjklmnpqrstvwxyz]{5,}")
_IPV4_ARPA_SUFFIXES = (".in-addr.arpa", ".ip6.arpa", ".local")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def extract_primary_label(domain: str) -> str:
    """Return the longest non-TLD label of a normalized domain name."""
    cleaned = domain.strip().lower().rstrip(".")
    parts = [part for part in cleaned.split(".") if part]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return max(parts[:-1], key=len)


class DGADetector:
    """Detect algorithmically suspicious DNS query names using lexical heuristics."""

    rule_name = "dga_lexical_heuristics_v1"

    def __init__(
        self,
        *,
        score_threshold: float = 55.0,
        length_threshold: int = 16,
        entropy_threshold: float = 3.45,
        digit_ratio_threshold: float = 0.20,
        low_vowel_ratio_threshold: float = 0.20,
    ) -> None:
        self.score_threshold = score_threshold
        self.length_threshold = length_threshold
        self.entropy_threshold = entropy_threshold
        self.digit_ratio_threshold = digit_ratio_threshold
        self.low_vowel_ratio_threshold = low_vowel_ratio_threshold
        self._alerted_domains: set[str] = set()

    def reset(self) -> None:
        self._alerted_domains.clear()

    def score_domain(self, domain: str) -> tuple[float, list[str], dict[str, Any]]:
        """Score a domain string and return (score, reasons, metrics)."""
        normalized = domain.strip().lower().rstrip(".")
        label = extract_primary_label(normalized)
        if not label or len(label) < 8:
            return 0.0, [], {"domain": normalized, "label": label, "length": len(label)}

        length = len(label)
        entropy = shannon_entropy(label)
        digits = sum(1 for ch in label if ch.isdigit())
        digit_ratio = digits / length
        letters = [ch for ch in label if ch.isalpha()]
        vowels = sum(1 for ch in letters if ch in "aeiou")
        vowel_ratio = (vowels / len(letters)) if letters else 0.0
        unique_ratio = len(set(label)) / length
        has_long_consonant_run = _CONSONANT_RUN_RE.search(label) is not None
        hyphens = label.count("-")

        score = 0.0
        reasons: list[str] = []

        if length >= self.length_threshold:
            score += 20.0 if length < 22 else 28.0
            reasons.append(f"Long label '{label}' ({length} chars >= {self.length_threshold})")
        if entropy >= self.entropy_threshold:
            score += 25.0 if entropy < 3.75 else 35.0
            reasons.append(f"High character entropy ({entropy:.2f} bits >= {self.entropy_threshold:.2f})")
        if digit_ratio >= self.digit_ratio_threshold:
            score += 20.0
            reasons.append(f"Elevated digit ratio ({digit_ratio:.0%} >= {self.digit_ratio_threshold:.0%})")
        if letters and vowel_ratio <= self.low_vowel_ratio_threshold:
            score += 18.0
            reasons.append(f"Low vowel ratio ({vowel_ratio:.0%} <= {self.low_vowel_ratio_threshold:.0%})")
        if has_long_consonant_run:
            score += 15.0
            reasons.append("Contains a run of 5+ consecutive consonants")
        if unique_ratio >= 0.85 and length >= 12:
            score += 10.0
            reasons.append(f"High character uniqueness ({unique_ratio:.0%})")
        if hyphens >= 3:
            score += 8.0
            reasons.append(f"Multiple hyphens in label ({hyphens})")

        metrics: dict[str, Any] = {
            "domain": normalized,
            "label": label,
            "length": length,
            "entropy": round(entropy, 3),
            "digit_ratio": round(digit_ratio, 3),
            "vowel_ratio": round(vowel_ratio, 3),
            "unique_char_ratio": round(unique_ratio, 3),
            "long_consonant_run": has_long_consonant_run,
        }
        return score, reasons, metrics

    def process_dns(self, record: dict[str, Any], timestamp: float) -> Alert | None:
        raw_query = record.get("query")
        if not isinstance(raw_query, str):
            return None
        domain = raw_query.strip().lower().rstrip(".")
        if not domain or domain in self._alerted_domains:
            return None
        if any(domain.endswith(suffix) for suffix in _IPV4_ARPA_SUFFIXES):
            return None

        score, reasons, metrics = self.score_domain(domain)
        if score < self.score_threshold or not reasons:
            return None

        self._alerted_domains.add(domain)
        rcode = str(record.get("rcode_name") or "").strip()
        if rcode == "NXDOMAIN":
            score += 10.0
            reasons.append("DNS response returned NXDOMAIN")

        confidence = clamp_confidence(score)
        metrics["qtype_name"] = str(record.get("qtype_name") or "")
        metrics["rcode_name"] = rcode or "unanswered"

        return Alert(
            alert_id=make_alert_id(),
            timestamp=epoch_to_utc_iso(timestamp),
            flow_id=str(record.get("uid") or f"dns:{domain}"),
            threat_class="DGA Domain",
            severity=severity_from_score(confidence),
            confidence_score=confidence,
            source_ip=str(record.get("id.orig_h") or "unknown"),
            destination_ip=str(record.get("id.resp_h") or "unknown"),
            evidence=tuple(reasons),
            description=(
                f"Suspicious DNS query '{domain}' matched lexical DGA heuristics "
                f"(score={confidence}, entropy={metrics['entropy']}, length={metrics['length']})."
            ),
            rule_name=self.rule_name,
            metadata=metrics,
        )
