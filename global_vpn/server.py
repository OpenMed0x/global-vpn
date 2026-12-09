"""Encrypted tunnel server that opens outbound connections for clients."""

from __future__ import annotations

import asyncio
import json
import logging

from .common.config import ServerConfig
from .common.crypto import derive_key
from .common.protocol import (
    MSG_AUTH,
    MSG_CLOSE,
    MSG_CONNECT,
    MSG_DATA,
    MSG_PING,
    MSG_PONG,
    recv_message,
    send_message,
)

log = logging.getLogger("global-vpn.server")


async def _remote_to_tunnel(remote_reader: asyncio.StreamReader, tunnel_writer: asyncio.StreamWriter, key: bytes) -> None:
    try:
        while True:
            data = await remote_reader.read(65536)
            if not data:
                break
            await send_message(tunnel_writer, key, MSG_DATA, data)
    finally:
        try:
            await send_message(tunnel_writer, key, MSG_CLOSE)
        except (ConnectionError, OSError):
            pass


async def _handle_connect(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, key: bytes, payload: bytes
) -> None:
    try:
        request = json.loads(payload.decode("utf-8"))
        host = str(request["host"])
        port = int(request["port"])
    except (ValueError, KeyError, TypeError) as exc:
        log.warning("bad CONNECT request: %s", exc)
        await send_message(writer, key, MSG_CLOSE)
        return

    try:
        remote_reader, remote_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=15
        )
    except (OSError, asyncio.TimeoutError) as exc:
        log.warning("cannot reach %s:%s: %s", host, port, exc)
        await send_message(writer, key, MSG_CLOSE)
        return

    pump = asyncio.create_task(_remote_to_tunnel(remote_reader, writer, key))
    try:
        while True:
            msg = await recv_message(reader, key)
            if msg.type == MSG_DATA:
                remote_writer.write(msg.payload)
                await remote_writer.drain()
            elif msg.type == MSG_CLOSE:
                break
            elif msg.type == MSG_PING:
                await send_message(writer, key, MSG_PONG)
            else:
                log.debug("unexpected message type %s from client", msg.type)
    finally:
        pump.cancel()
        remote_writer.close()
        try:
            await remote_writer.wait_closed()
        except ConnectionError:
            pass


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, key: bytes) -> None:
    peer = writer.get_extra_info("peername")
    log.info("client connected: %s", peer)
    try:
        first = await recv_message(reader, key)
        if first.type != MSG_AUTH:
            raise ValueError("first message must be AUTH")
        log.info("client authenticated: %s", peer)
        while True:
            msg = await recv_message(reader, key)
            if msg.type == MSG_CONNECT:
                await _handle_connect(reader, writer, key, msg.payload)
            elif msg.type == MSG_PING:
                await send_message(writer, key, MSG_PONG)
            elif msg.type == MSG_CLOSE:
                break
            else:
                log.debug("ignoring message type %s from %s", msg.type, peer)
    except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError) as exc:
        log.info("client %s disconnected: %s", peer, exc)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass
    log.info("client connection ended: %s", peer)


async def start_server(config: ServerConfig) -> asyncio.Server:
    """Start and return the VPN server (useful for embedding and tests)."""
    key = derive_key(config.password)
    server = await asyncio.start_server(
        lambda reader, writer: handle_client(reader, writer, key),
        config.listen_host,
        config.listen_port,
    )
    log.info("VPN server listening on %s:%s", config.listen_host, config.listen_port)
    return server


async def run_server(config: ServerConfig) -> None:
    server = await start_server(config)
    async with server:
        await server.serve_forever()
