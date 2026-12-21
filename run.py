"""Single-command entry point for the offline PCAP replay web dashboard."""

from __future__ import annotations

import os

from src.web.app import create_app


def main() -> None:
    host = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
    port = int(os.environ.get("DASHBOARD_PORT", "5000"))
    app = create_app()
    print(f"Starting Network Threat Detection Dashboard at http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
