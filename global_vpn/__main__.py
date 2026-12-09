"""Command line entry point: python -m global_vpn {server,client} -c FILE"""

from __future__ import annotations

import argparse
import asyncio
import logging

from .client import run_client
from .common.config import ClientConfig, ServerConfig
from .server import run_server


def main() -> None:
    parser = argparse.ArgumentParser(prog="global-vpn", description="A small encrypted tunnel VPN")
    subparsers = parser.add_subparsers(dest="command", required=True)

    server_parser = subparsers.add_parser("server", help="run the VPN server")
    server_parser.add_argument("-c", "--config", required=True, help="path to server JSON config")

    client_parser = subparsers.add_parser("client", help="run the VPN client")
    client_parser.add_argument("-c", "--config", required=True, help="path to client JSON config")

    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.command == "server":
        asyncio.run(run_server(ServerConfig.from_file(args.config)))
    else:
        asyncio.run(run_client(ClientConfig.from_file(args.config)))


if __name__ == "__main__":
    main()
