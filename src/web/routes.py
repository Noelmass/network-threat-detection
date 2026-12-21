"""HTTP routes and JSON API for the offline PCAP replay dashboard."""

from __future__ import annotations

from flask import Blueprint, Response, jsonify, render_template, request

from src.detection.models import VALID_SEVERITIES, VALID_THREAT_CLASSES
from src.processing.replay import ReplayManager, list_available_pcaps


def create_blueprint(
    replay_manager: ReplayManager,
    *,
    zeek_bin: str | None = None,
) -> Blueprint:
    """Register dashboard HTML and REST API endpoints."""
    bp = Blueprint("dashboard", __name__)

    @bp.get("/")
    def index() -> str:
        return render_template(
            "dashboard.html",
            threat_classes=VALID_THREAT_CLASSES,
            severities=VALID_SEVERITIES,
        )

    @bp.get("/api/pcaps")
    def api_pcaps() -> Response:
        items = list_available_pcaps(
            raw_dir=replay_manager.raw_dir,
            zeek_output_root=replay_manager.zeek_output_root,
        )
        return jsonify({"pcaps": [item.to_dict() for item in items]})

    @bp.get("/api/status")
    def api_status() -> Response:
        return jsonify(replay_manager.get_status())

    @bp.get("/api/alerts")
    def api_alerts() -> Response:
        threat_class = request.args.get("threat_class", "ALL").strip()
        severity = request.args.get("severity", "ALL").strip().upper()
        if threat_class != "ALL" and threat_class not in VALID_THREAT_CLASSES:
            return jsonify({"error": f"Invalid threat_class filter: {threat_class}"}), 400
        if severity != "ALL" and severity not in VALID_SEVERITIES:
            return jsonify({"error": f"Invalid severity filter: {severity}"}), 400
        alerts = replay_manager.get_alerts(
            threat_class=threat_class,
            severity=severity,
        )
        return jsonify({"alerts": alerts, "count": len(alerts)})

    @bp.post("/api/replay/start")
    def api_replay_start() -> tuple[Response, int] | Response:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Expected JSON request body."}), 400

        pcap_id = payload.get("pcap_id")
        if not isinstance(pcap_id, str) or not pcap_id.strip():
            return jsonify({"error": "Missing 'pcap_id'."}), 400

        raw_pace = payload.get("pace_ms", 0)
        try:
            pace_ms = int(raw_pace)
        except (TypeError, ValueError):
            return jsonify({"error": "'pace_ms' must be an integer."}), 400

        reuse_cached = bool(payload.get("reuse_cached", True))

        try:
            status = replay_manager.start_replay(
                pcap_id,
                pace_ms=pace_ms,
                reuse_cached=reuse_cached,
                zeek_bin=zeek_bin,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409

        return jsonify(status), 202

    @bp.post("/api/replay/stop")
    def api_replay_stop() -> Response:
        status = replay_manager.stop_replay()
        return jsonify(status)

    return bp
