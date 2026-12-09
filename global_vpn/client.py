"""VPN client exposing a local SOCKS5 proxy backed by the encrypted tunnel."""

from __future__ import annotations

import asyncio
import logging

from .common.config import ClientConfig
from .common.crypto import derive_key
from .common.protocol import (
    MSG_AUTH,
    MSG_CLOSE,
    MSG_CONNECT,
    MSG_DATA,
    MSG_PONG,
    json_payload,
    recv_message,
    send_message,
)
from .common.socks5 import socks5_accept, socks5_reply

log = logging.getLogger("global-vpn.client")


async def _local_to_tunnel(local_reader: asyncio.StreamReader, tunnel_writer: asyncio.StreamWriter, key: bytes) -> None:
    while True:
        data = await local_reader.read(65536)
        if not data:
            break
        await send_message(tunnel_writer, key, MSG_DATA, data)
    try:
        await send_message(tunnel_writer, key, MSG_CLOSE)
    except (ConnectionError, OSError):
        pass


async def _tunnel_to_local(tunnel_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter, key: bytes) -> None:
    while True:
        msg = await recv_message(tunnel_reader, key)
        if msg.type == MSG_DATA:
            local_writer.write(msg.payload)
            await local_writer.drain()
        elif msg.type == MSG_CLOSE:
            break
        elif msg.type == MSG_PONG:
            continue


async def _handle_socks(
    local_reader: asyncio.StreamReader,
    local_writer: asyncio.StreamWriter,
    config: ClientConfig,
    key: bytes,
) -> None:
    peer = local_writer.get_extra_info("peername")
    try:
        host, port = await socks5_accept(local_reader, local_writer)
    except (ValueError, asyncio.IncompleteReadError) as exc:
        log.info("bad SOCKS5 handshake from %s: %s", peer, exc)
        local_writer.close()
        return

    try:
        tunnel_reader, tunnel_writer = await asyncio.wait_for(
            asyncio.open_connection(config.server_host, config.server_port), timeout=15
        )
        await send_message(tunnel_writer, key, MSG_AUTH)
        await send_message(tunnel_writer, key, MSG_CONNECT, json_payload({"host": host, "port": port}))
        await socks5_reply(local_writer, True)
    except (OSError, asyncio.TimeoutError) as exc:
        log.warning("cannot establish tunnel to %s:%s: %s", config.server_host, config.server_port, exc)
        try:
            await socks5_reply(local_writer, False)
        except (ConnectionError, OSError):
            pass
        local_writer.close()
        return

    tasks = [
        asyncio.create_task(_local_to_tunnel(local_reader, tunnel_writer, key)),
        asyncio.create_task(_tunnel_to_local(tunnel_reader, local_writer, key)),
    ]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in done:
            exc = task.exception()
            if exc and not isinstance(exc, (ConnectionError, OSError)):
                log.debug("relay task ended with %s", exc)
    finally:
        tunnel_writer.close()
        local_writer.close()
        await asyncio.gather(tunnel_writer.wait_closed(), local_writer.wait_closed(), return_exceptions=True)
    log.info("connection closed: %s -> %s:%s", peer, host, port)


async def start_client(config: ClientConfig) -> asyncio.Server:
    """Start and return the local SOCKS5 listener."""
    key = derive_key(config.password)
    server = await asyncio.start_server(
        lambda reader, writer: _handle_socks(reader, writer, config, key),
        config.socks_host,
        config.socks_port,
    )
    log.info("local SOCKS5 proxy listening on %s:%s", config.socks_host, config.socks_port)
    return server


async def run_client(config: ClientConfig) -> None:
    server = await start_client(config)
    async with server:
        await server.serve_forever()
