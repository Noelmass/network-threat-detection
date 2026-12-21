"""Flask application factory for the Network Threat Detection Dashboard."""

from __future__ import annotations

from pathlib import Path
from flask import Flask

from src.processing.replay import (
    DEFAULT_RAW_DIR,
    DEFAULT_ZEEK_OUTPUT_ROOT,
    ReplayManager,
)
from src.web.routes import create_blueprint


def create_app(
    *,
    raw_dir: Path | str = DEFAULT_RAW_DIR,
    zeek_output_root: Path | str = DEFAULT_ZEEK_OUTPUT_ROOT,
    chunk_size: int = 250,
    zeek_bin: str | None = None,
) -> Flask:
    """Create and configure the Flask dashboard application."""
    web_dir = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(web_dir / "templates"),
        static_folder=str(web_dir / "static"),
    )
    app.config["JSON_SORT_KEYS"] = False

    replay_manager = ReplayManager(
        raw_dir=raw_dir,
        zeek_output_root=zeek_output_root,
        chunk_size=chunk_size,
    )
    app.config["REPLAY_MANAGER"] = replay_manager
    app.register_blueprint(create_blueprint(replay_manager, zeek_bin=zeek_bin))
    return app
