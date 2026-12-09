"""SQLite persistence for server settings and peers."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .config import Peer, ServerSettings


class Store:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init(self) -> None:
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS peers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    public_key TEXT NOT NULL UNIQUE,
                    private_key TEXT NOT NULL,
                    address TEXT NOT NULL UNIQUE,
                    allowed_ips TEXT NOT NULL DEFAULT '',
                    endpoint TEXT NOT NULL DEFAULT '',
                    preshared_key TEXT NOT NULL DEFAULT '',
                    persistent_keepalive INTEGER NOT NULL DEFAULT 25,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    notes TEXT NOT NULL DEFAULT '',
                    tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS traffic_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    peer_id INTEGER NOT NULL,
                    sampled_at TEXT NOT NULL DEFAULT (datetime('now')),
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL
                )
                """
            )
            # --- migrations for databases created before these columns existed ---
            existing = {row["name"] for row in conn.execute("PRAGMA table_info(peers)")}
            for column, definition in (
                ("rx_limit_mbps", "REAL NOT NULL DEFAULT 0"),
                ("tx_limit_mbps", "REAL NOT NULL DEFAULT 0"),
                ("quota_gb", "REAL NOT NULL DEFAULT 0"),
                ("quota_used_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if column not in existing:
                    conn.execute(f"ALTER TABLE peers ADD COLUMN {column} {definition}")

    # ---- settings -----------------------------------------------------
    def get_settings(self) -> ServerSettings:
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = {row["key"]: json.loads(row["value"]) for row in rows}
        return ServerSettings(**data)

    def save_settings(self, settings: ServerSettings) -> None:
        data = {
            "interface": settings.interface,
            "private_key": settings.private_key,
            "address": settings.address,
            "listen_port": settings.listen_port,
            "dns": settings.dns,
            "mtu": settings.mtu,
            "public_host": settings.public_host,
            "client_allowed_ips": settings.client_allowed_ips,
            "post_up": settings.post_up,
            "post_down": settings.post_down,
        }
        with self._connect() as conn:
            for key, value in data.items():
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, json.dumps(value)),
                )

    # ---- peers --------------------------------------------------------
    @staticmethod
    def _row_to_peer(row: sqlite3.Row) -> Peer:
        keys = row.keys()
        return Peer(
            name=row["name"],
            public_key=row["public_key"],
            private_key=row["private_key"],
            address=row["address"],
            allowed_ips=row["allowed_ips"],
            endpoint=row["endpoint"],
            preshared_key=row["preshared_key"],
            persistent_keepalive=row["persistent_keepalive"],
            enabled=bool(row["enabled"]),
            notes=row["notes"],
            peer_id=row["id"],
            created_at=row["created_at"],
            tags=json.loads(row["tags"] or "[]"),
            rx_limit_mbps=row["rx_limit_mbps"] if "rx_limit_mbps" in keys else 0,
            tx_limit_mbps=row["tx_limit_mbps"] if "tx_limit_mbps" in keys else 0,
            quota_gb=row["quota_gb"] if "quota_gb" in keys else 0,
            quota_used_bytes=row["quota_used_bytes"] if "quota_used_bytes" in keys else 0,
        )

    def list_peers(self) -> list[Peer]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM peers ORDER BY id").fetchall()
        return [self._row_to_peer(row) for row in rows]

    def get_peer(self, peer_id: int) -> Peer | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM peers WHERE id = ?", (peer_id,)).fetchone()
        return self._row_to_peer(row) if row else None

    def add_peer(self, peer: Peer) -> Peer:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO peers
                (name, public_key, private_key, address, allowed_ips, endpoint,
                 preshared_key, persistent_keepalive, enabled, notes, tags,
                 rx_limit_mbps, tx_limit_mbps, quota_gb, quota_used_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    peer.name, peer.public_key, peer.private_key, peer.address,
                    peer.allowed_ips, peer.endpoint, peer.preshared_key,
                    peer.persistent_keepalive, int(peer.enabled), peer.notes,
                    json.dumps(peer.tags), peer.rx_limit_mbps, peer.tx_limit_mbps,
                    peer.quota_gb, peer.quota_used_bytes,
                ),
            )
            peer_id = cursor.lastrowid
        self.log("peer_added", f"{peer.name} ({peer.address})")
        return self.get_peer(peer_id)  # type: ignore[return-value]

    def update_peer(self, peer_id: int, **changes) -> Peer | None:
        allowed = {
            "name", "public_key", "private_key", "address", "allowed_ips",
            "endpoint", "preshared_key", "persistent_keepalive", "enabled", "notes",
            "tags", "rx_limit_mbps", "tx_limit_mbps", "quota_gb", "quota_used_bytes",
        }
        fields = {k: v for k, v in changes.items() if k in allowed}
        if not fields:
            return self.get_peer(peer_id)
        if "tags" in fields:
            fields["tags"] = json.dumps(fields["tags"])
        if "enabled" in fields:
            fields["enabled"] = int(bool(fields["enabled"]))
        assignments = ", ".join(f"{key} = ?" for key in fields)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE peers SET {assignments} WHERE id = ?",
                (*fields.values(), peer_id),
            )
        self.log("peer_updated", ", ".join(fields))
        return self.get_peer(peer_id)

    def delete_peer(self, peer_id: int) -> None:
        peer = self.get_peer(peer_id)
        with self._connect() as conn:
            conn.execute("DELETE FROM peers WHERE id = ?", (peer_id,))
            conn.execute("DELETE FROM traffic_samples WHERE peer_id = ?", (peer_id,))
        if peer:
            self.log("peer_removed", f"{peer.name} ({peer.address})")

    def used_addresses(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT address FROM peers").fetchall()
        return [row["address"] for row in rows]

    # ---- traffic accounting -------------------------------------------
    def latest_sample(self, peer_id: int) -> tuple[int, int] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT rx_bytes, tx_bytes FROM traffic_samples WHERE peer_id = ? "
                "ORDER BY id DESC LIMIT 1",
                (peer_id,),
            ).fetchone()
        return (row["rx_bytes"], row["tx_bytes"]) if row else None

    def record_sample(self, peer_id: int, rx_bytes: int, tx_bytes: int) -> tuple[int, int]:
        """Record a cumulative counter sample; return (rx_delta, tx_delta)."""
        previous = self.latest_sample(peer_id)
        rx_delta = max(0, rx_bytes - previous[0]) if previous else 0
        tx_delta = max(0, tx_bytes - previous[1]) if previous else 0
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO traffic_samples(peer_id, rx_bytes, tx_bytes) VALUES (?, ?, ?)",
                (peer_id, rx_bytes, tx_bytes),
            )
            conn.execute(
                "UPDATE peers SET quota_used_bytes = quota_used_bytes + ? WHERE id = ?",
                (rx_delta + tx_delta, peer_id),
            )
        return rx_delta, tx_delta

    def samples(self, peer_id: int, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT sampled_at, rx_bytes, tx_bytes FROM traffic_samples "
                "WHERE peer_id = ? ORDER BY id DESC LIMIT ?",
                (peer_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def usage_series(self, peer_id: int, limit: int = 100) -> list[dict]:
        """Return a chronological series for charting.

        Each point carries the cumulative counters plus per-interval deltas
        (rx_delta / tx_delta). The first point has zero deltas because it is
        only the baseline. ``sampled_at`` is rewritten to ISO-8601 with a
        ``+00:00`` suffix for stable client-side parsing.
        """
        rows = list(reversed(self.samples(peer_id, limit)))
        series: list[dict] = []
        prev_rx = prev_tx = None
        for row in rows:
            stamp = row["sampled_at"].replace(" ", "T") + "+00:00"
            rx, tx = row["rx_bytes"], row["tx_bytes"]
            series.append({
                "time": stamp,
                "rx_bytes": rx,
                "tx_bytes": tx,
                "rx_delta": max(0, rx - prev_rx) if prev_rx is not None else 0,
                "tx_delta": max(0, tx - prev_tx) if prev_tx is not None else 0,
            })
            prev_rx, prev_tx = rx, tx
        return series

    # ---- audit --------------------------------------------------------
    def log(self, action: str, detail: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit(action, detail) VALUES (?, ?)", (action, detail)
            )

    def audit_log(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT timestamp, action, detail FROM audit ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
