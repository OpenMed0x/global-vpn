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
            # --- billing: customers / subscriptions / payments ---
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS customers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL DEFAULT '',
                    company TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reminders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    subscription_id INTEGER NOT NULL,
                    days_before INTEGER NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL DEFAULT '',
                    backend TEXT NOT NULL DEFAULT 'log',
                    sent_at TEXT NOT NULL DEFAULT (datetime('now')),
                    UNIQUE(subscription_id, days_before)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS subscriptions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id INTEGER NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'yearly',
                    status TEXT NOT NULL DEFAULT 'active',
                    started_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    canceled_at TEXT,
                    payment_id INTEGER,
                    created_at TEXT NOT NULL DEFAULT (datetime('now')),
                    FOREIGN KEY(customer_id) REFERENCES customers(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS payments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id INTEGER NOT NULL DEFAULT 0,
                    plan TEXT NOT NULL DEFAULT 'yearly',
                    currency TEXT NOT NULL,
                    amount_minor INTEGER NOT NULL,
                    provider TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    external_id TEXT NOT NULL DEFAULT '',
                    checkout_url TEXT NOT NULL DEFAULT '',
                    qr_uri TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT (datetime('now')),
                    paid_at TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_payments_external "
                "ON payments(provider, external_id)"
            )
            # --- migrations for databases created before these columns existed ---
            existing = {row["name"] for row in conn.execute("PRAGMA table_info(peers)")}
            for column, definition in (
                ("rx_limit_mbps", "REAL NOT NULL DEFAULT 0"),
                ("tx_limit_mbps", "REAL NOT NULL DEFAULT 0"),
                ("quota_gb", "REAL NOT NULL DEFAULT 0"),
                ("quota_used_bytes", "INTEGER NOT NULL DEFAULT 0"),
                ("customer_id", "INTEGER"),
            ):
                if column not in existing:
                    conn.execute(f"ALTER TABLE peers ADD COLUMN {column} {definition}")
            # customers.is_admin for databases created before admin support
            cust_cols = {row["name"] for row in conn.execute("PRAGMA table_info(customers)")}
            if "is_admin" not in cust_cols:
                conn.execute("ALTER TABLE customers ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")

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
            customer_id=row["customer_id"] if "customer_id" in keys else None,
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
                 rx_limit_mbps, tx_limit_mbps, quota_gb, quota_used_bytes, customer_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    peer.name, peer.public_key, peer.private_key, peer.address,
                    peer.allowed_ips, peer.endpoint, peer.preshared_key,
                    peer.persistent_keepalive, int(peer.enabled), peer.notes,
                    json.dumps(peer.tags), peer.rx_limit_mbps, peer.tx_limit_mbps,
                    peer.quota_gb, peer.quota_used_bytes, peer.customer_id,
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
            "customer_id",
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

    # ---- customers ----------------------------------------------------
    def add_customer(self, email: str, name: str = "", company: str = "",
                     notes: str = "", is_admin: bool = False) -> dict:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO customers(email, name, company, notes, is_admin) "
                "VALUES (?, ?, ?, ?, ?)",
                (email.strip().lower(), name.strip(), company.strip(), notes.strip(),
                 int(bool(is_admin))),
            )
            cid = cursor.lastrowid
        self.log("customer_added", email)
        return self.get_customer(cid)  # type: ignore[return-value]

    def get_customer(self, customer_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
        return dict(row) if row else None

    def find_customer_by_email(self, email: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM customers WHERE email = ?", (email.strip().lower(),)
            ).fetchone()
        return dict(row) if row else None

    def list_customers(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT c.*,
                          (SELECT s.status FROM subscriptions s
                           WHERE s.customer_id = c.id
                             AND s.status IN ('active','canceled','expired')
                           ORDER BY s.id DESC LIMIT 1) AS subscription_status,
                          (SELECT MAX(s.expires_at) FROM subscriptions s
                           WHERE s.customer_id = c.id) AS expires_at,
                          (SELECT COUNT(*) FROM peers p WHERE p.customer_id = c.id) AS peer_count
                   FROM customers c ORDER BY c.id"""
            ).fetchall()
        return [dict(row) for row in rows]

    def update_customer(self, customer_id: int, **changes) -> dict | None:
        allowed = {"email", "name", "company", "notes", "status", "is_admin"}
        fields = {k: v for k, v in changes.items() if k in allowed}
        if "email" in fields:
            fields["email"] = str(fields["email"]).strip().lower()
        if "is_admin" in fields:
            fields["is_admin"] = int(bool(fields["is_admin"]))
        if not fields:
            return self.get_customer(customer_id)
        assignments = ", ".join(f"{k} = ?" for k in fields)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE customers SET {assignments} WHERE id = ?",
                (*fields.values(), customer_id),
            )
        return self.get_customer(customer_id)

    def delete_customer(self, customer_id: int) -> None:
        customer = self.get_customer(customer_id)
        with self._connect() as conn:
            conn.execute("UPDATE peers SET customer_id = NULL WHERE customer_id = ?", (customer_id,))
            conn.execute("DELETE FROM subscriptions WHERE customer_id = ?", (customer_id,))
            conn.execute("DELETE FROM customers WHERE id = ?", (customer_id,))
        if customer:
            self.log("customer_removed", customer["email"])

    # ---- subscriptions ------------------------------------------------
    def add_subscription(self, customer_id: int, plan: str, started_at: str,
                         expires_at: str, payment_id: int | None = None) -> dict:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO subscriptions(customer_id, plan, status, started_at, "
                "expires_at, payment_id) VALUES (?, ?, 'active', ?, ?, ?)",
                (customer_id, plan, started_at, expires_at, payment_id),
            )
            sid = cursor.lastrowid
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM subscriptions WHERE id = ?", (sid,)).fetchone()
        result = dict(row)
        self.log("subscription_created", f"customer={customer_id} plan={plan} until={expires_at}")
        return result

    def get_subscription(self, subscription_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM subscriptions WHERE id = ?", (subscription_id,)
            ).fetchone()
        return dict(row) if row else None

    def active_subscription(self, customer_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM subscriptions WHERE customer_id = ? AND status = 'active' "
                "ORDER BY id DESC LIMIT 1", (customer_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_subscriptions(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT s.*, c.email, c.name FROM subscriptions s "
                "JOIN customers c ON c.id = s.customer_id ORDER BY s.id DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def cancel_subscription(self, subscription_id: int) -> dict | None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE subscriptions SET status='canceled', canceled_at=datetime('now') "
                "WHERE id = ? AND status='active'", (subscription_id,)
            )
            row = conn.execute("SELECT * FROM subscriptions WHERE id = ?", (subscription_id,)).fetchone()
        if row:
            self.log("subscription_canceled", f"subscription={subscription_id}")
        return dict(row) if row else None

    def expire_subscriptions(self, now: str) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE subscriptions SET status='expired' "
                "WHERE status='active' AND expires_at < ?", (now,)
            )
        return cursor.rowcount

    # ---- payments ------------------------------------------------------
    def add_payment(self, customer_id: int, plan: str, currency: str,
                    amount_minor: int, provider: str, *, external_id: str = "",
                    checkout_url: str = "", qr_uri: str = "",
                    status: str = "pending") -> dict:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO payments(customer_id, plan, currency, amount_minor, provider, "
                "status, external_id, checkout_url, qr_uri) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (customer_id, plan, currency, amount_minor, provider, status,
                 external_id, checkout_url, qr_uri),
            )
            pid = cursor.lastrowid
            row = conn.execute("SELECT * FROM payments WHERE id = ?", (pid,)).fetchone()
        return dict(row)

    def get_payment(self, payment_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        return dict(row) if row else None

    def update_payment_fields(self, payment_id: int, **changes) -> dict | None:
        allowed = {"external_id", "checkout_url", "qr_uri", "status", "amount_minor"}
        fields = {k: v for k, v in changes.items() if k in allowed}
        if not fields:
            return self.get_payment(payment_id)
        assignments = ", ".join(f"{k} = ?" for k in fields)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE payments SET {assignments} WHERE id = ?",
                (*fields.values(), payment_id),
            )
            row = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        return dict(row) if row else None

    def find_payment_by_external(self, provider: str, external_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM payments WHERE provider = ? AND external_id = ?",
                (provider, external_id),
            ).fetchone()
        return dict(row) if row else None

    def mark_payment_paid(self, payment_id: int, external_id: str = "") -> dict | None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE payments SET status='paid', paid_at=datetime('now'), "
                "external_id = CASE WHEN ? != '' THEN ? ELSE external_id END WHERE id = ?",
                (external_id, external_id, payment_id),
            )
            row = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if row and row["status"] == "paid":
            self.log("payment_paid", f"payment={payment_id} amount={row['amount_minor']} {row['currency']}")
        return dict(row) if row else None

    def mark_payment_failed(self, payment_id: int) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE payments SET status='failed' WHERE id = ?", (payment_id,))

    def list_payments(self, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT p.*, c.email FROM payments p "
                "LEFT JOIN customers c ON c.id = p.customer_id ORDER BY p.id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def revenue_summary(self) -> dict:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT currency, COALESCE(SUM(amount_minor),0) AS total, COUNT(*) AS cnt "
                "FROM payments WHERE status='paid' GROUP BY currency"
            ).fetchall()
        by_currency = {row["currency"]: {"minor": row["total"], "count": row["cnt"]}
                       for row in rows}
        return {"by_currency": by_currency}

    # ---- reminders ----------------------------------------------------
    def reminder_sent(self, subscription_id: int, days_before: int) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM reminders WHERE subscription_id = ? AND days_before = ?",
                (subscription_id, days_before),
            ).fetchone()
        return row is not None

    def record_reminder(self, subscription_id: int, days_before: int,
                        recipient: str, subject: str = "", backend: str = "log") -> bool:
        """Insert a reminder record. Returns True if newly recorded (dedup)."""
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO reminders(subscription_id, days_before, "
                "recipient, subject, backend) VALUES (?, ?, ?, ?, ?)",
                (subscription_id, days_before, recipient, subject, backend),
            )
            inserted = cursor.rowcount > 0
        if inserted:
            self.log("reminder_sent",
                     f"subscription={subscription_id} days_before={days_before} to={recipient}")
        return inserted

    def list_reminders(self, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT r.*, c.email FROM reminders r "
                "LEFT JOIN subscriptions s ON s.id = r.subscription_id "
                "LEFT JOIN customers c ON c.id = s.customer_id "
                "ORDER BY r.id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
