"""Messages carried inside the encrypted tunnel."""

from __future__ import annotations

import asyncio
import json
import struct
from dataclasses import dataclass

from .crypto import LENGTH_PREFIX, MAX_FRAME_SIZE, decrypt_frame, encrypt_frame

MSG_AUTH = 0x01
MSG_CONNECT = 0x02
MSG_DATA = 0x03
MSG_CLOSE = 0x04
MSG_PING = 0x05
MSG_PONG = 0x06

_HEADER = struct.Struct(">BI")


@dataclass(slots=True)
class Message:
    type: int
    payload: bytes


def pack_message(msg_type: int, payload: bytes = b"") -> bytes:
    if not 0 <= msg_type <= 255:
        raise ValueError("message type out of range")
    return _HEADER.pack(msg_type, len(payload)) + payload


def unpack_message(data: bytes) -> Message:
    if len(data) < _HEADER.size:
        raise ValueError("message too short")
    msg_type, length = _HEADER.unpack_from(data)
    payload = data[_HEADER.size : _HEADER.size + length]
    if len(payload) != length:
        raise ValueError("truncated message payload")
    return Message(msg_type, payload)


def json_payload(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    prefix = await reader.readexactly(LENGTH_PREFIX.size)
    (length,) = LENGTH_PREFIX.unpack(prefix)
    if length <= 0 or length > MAX_FRAME_SIZE:
        raise ValueError(f"invalid frame length: {length}")
    return prefix + await reader.readexactly(length)


async def send_message(
    writer: asyncio.StreamWriter, key: bytes, msg_type: int, payload: bytes = b""
) -> None:
    writer.write(encrypt_frame(key, pack_message(msg_type, payload)))
    await writer.drain()


async def recv_message(reader: asyncio.StreamReader, key: bytes) -> Message:
    return unpack_message(decrypt_frame(key, await read_frame(reader)))
