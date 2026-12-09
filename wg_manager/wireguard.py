"""Parse `wg show` status output (read-only, no root required)."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass


@dataclass
class PeerStatus:
    public_key: str
    endpoint: str = ""
    allowed_ips: str = ""
    last_handshake: str = ""
    rx_bytes: int = 0
    tx_bytes: int = 0


def _parse_time(value: str) -> str:
    if re.fullmatch(r"\d+", value or ""):
        # epoch seconds -> readable UTC string
        from datetime import datetime, timezone

        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    return value


def parse_dump(text: str) -> tuple[list[str], dict[str, PeerStatus]]:
    """Parse `wg show <iface> dump` output.

    First line: privatekey, publickey, listen_port, fwmark
    Following lines: publickey, presharedkey, endpoint, allowed_ips,
    last_handshake, rx, tx, persistent_keepalive
    """
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return [], {}

    interface_info: list[str] = []
    statuses: dict[str, PeerStatus] = {}

    def split(line: str) -> list[str]:
        parts = line.split("\t")
        return parts if len(parts) >= 2 else line.split()

    first = split(lines[0])
    if len(first) >= 3 and first[0] != "privatekey":
        interface_info = first
        start = 1
    else:
        start = 0

    for line in lines[start:]:
        fields = split(line)
        if len(fields) < 7 or fields[0] == "publickey":
            continue
        key = fields[0]
        statuses[key] = PeerStatus(
            public_key=key,
            endpoint=fields[2],
            allowed_ips=fields[3],
            last_handshake=_parse_time(fields[4]),
            rx_bytes=int(fields[5] or 0),
            tx_bytes=int(fields[6] or 0),
        )
    return interface_info, statuses


def read_status(interface: str) -> tuple[list[str], dict[str, PeerStatus]]:
    """Run `wg show <iface> dump` if available; return empty status otherwise."""
    try:
        result = subprocess.run(
            ["wg", "show", interface, "dump"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return [], {}
    if result.returncode != 0:
        return [], {}
    return parse_dump(result.stdout)
