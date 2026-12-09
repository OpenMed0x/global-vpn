"""Configuration objects loaded from JSON files."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def _read_json(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config must be a JSON object")
    return data


@dataclass(slots=True)
class ServerConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 8888
    password: str = "change-me"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ServerConfig":
        return cls(
            listen_host=str(data.get("listen_host", "0.0.0.0")),
            listen_port=int(data.get("listen_port", 8888)),
            password=str(data.get("password", "change-me")),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "ServerConfig":
        return cls.from_dict(_read_json(path))


@dataclass(slots=True)
class ClientConfig:
    server_host: str = "127.0.0.1"
    server_port: int = 8888
    password: str = "change-me"
    socks_host: str = "127.0.0.1"
    socks_port: int = 1080

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ClientConfig":
        return cls(
            server_host=str(data.get("server_host", "127.0.0.1")),
            server_port=int(data.get("server_port", 8888)),
            password=str(data.get("password", "change-me")),
            socks_host=str(data.get("socks_host", "127.0.0.1")),
            socks_port=int(data.get("socks_port", 1080)),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "ClientConfig":
        return cls.from_dict(_read_json(path))
