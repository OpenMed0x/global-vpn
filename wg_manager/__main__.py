"""CLI entry point: python -m wg_manager [--host ...] [--port ...]"""

from __future__ import annotations

import argparse
import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(prog="wg-manager", description="WireGuard network manager")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9000, help="bind port (default: 9000)")
    parser.add_argument("--reload", action="store_true", help="enable auto-reload (development)")
    args = parser.parse_args()
    uvicorn.run("wg_manager.app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
