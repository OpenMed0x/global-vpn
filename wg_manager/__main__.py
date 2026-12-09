"""CLI entry point: python -m wg_manager [--host ...] [--port ...]"""

from __future__ import annotations

import argparse
import os

import uvicorn

from . import __version__


def main() -> None:
    parser = argparse.ArgumentParser(prog="wg-manager", description="WireGuard network manager")
    parser.add_argument("--host", default=os.environ.get("WG_BIND_HOST", "127.0.0.1"),
                        help="bind address (default: 127.0.0.1, env WG_BIND_HOST)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("WG_BIND_PORT", "9000")),
                        help="bind port (default: 9000, env WG_BIND_PORT)")
    parser.add_argument("--reload", action="store_true", help="enable auto-reload (development)")
    parser.add_argument("--version", action="version", version=f"wg-manager {__version__}")
    args = parser.parse_args()
    uvicorn.run("wg_manager.app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
