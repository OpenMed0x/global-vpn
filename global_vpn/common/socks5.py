"""Minimal SOCKS5 (CONNECT, no-auth) protocol handling."""

from __future__ import annotations

import asyncio
import socket
import struct

NO_AUTH = 0x00


async def socks5_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> tuple[str, int]:
    """Perform the SOCKS5 greeting and return the requested (host, port)."""
    ver, nmethods = await reader.readexactly(2)
    if ver != 0x05:
        raise ValueError("not a SOCKS5 client")
    methods = await reader.readexactly(nmethods)
    if NO_AUTH not in methods:
        raise ValueError("client does not offer the no-auth method")
    writer.write(b"\x05\x00")
    await writer.drain()

    ver, cmd, rsv, atyp = await reader.readexactly(4)
    if ver != 0x05 or cmd != 0x01 or rsv != 0x00:
        raise ValueError("unsupported SOCKS5 command")
    if atyp == 0x01:
        host = socket.inet_ntoa(await reader.readexactly(4))
    elif atyp == 0x03:
        length = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(length)).decode("ascii")
    elif atyp == 0x04:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        raise ValueError("unsupported SOCKS5 address type")
    (port,) = struct.unpack(">H", await reader.readexactly(2))
    return host, port


async def socks5_reply(writer: asyncio.StreamWriter, success: bool = True) -> None:
    """Send a SOCKS5 CONNECT reply."""
    rep = 0x00 if success else 0x01
    writer.write(
        struct.pack(">BBBB", 0x05, rep, 0x00, 0x01)
        + socket.inet_aton("0.0.0.0")
        + struct.pack(">H", 0)
    )
    await writer.drain()
