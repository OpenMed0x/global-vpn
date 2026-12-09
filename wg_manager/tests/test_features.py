"""Tests for traffic control, bulk import/export and auth/session features."""

import csv
import io
import json
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from wg_manager import auth, config as cfg
from wg_manager.keys import generate_keypair


# ---------------- traffic rules ----------------
def test_traffic_rules_render():
    settings = cfg.ServerSettings(interface="wg0", private_key=generate_keypair().private)
    peers = [
        cfg.Peer(name="a", public_key=generate_keypair().public, address="10.8.0.2/32",
                 rx_limit_mbps=5, tx_limit_mbps=10, enabled=True),
        cfg.Peer(name="b", public_key=generate_keypair().public, address="10.8.0.3/32",
                 enabled=True),
    ]
    up = cfg.render_traffic_rules(settings, peers)
    down = cfg.render_traffic_rules_down(settings)
    assert "match ip src 10.8.0.2/32 police rate 5mbit" in up
    assert "match ip dst 10.8.0.2/32 classid 1:1001" in up
    assert "10.8.0.3" not in up
    assert "tc qdisc del dev wg0 root" in down


# ---------------- quota accounting ----------------
def test_quota_accounting(tmp_path):
    from wg_manager.store import Store
    store = Store(tmp_path / "quota.db")
    peer = store.add_peer(cfg.Peer(name="q", public_key=generate_keypair().public,
                                   private_key=generate_keypair().private,
                                   address="10.8.0.2/32", quota_gb=1))
    store.record_sample(peer.peer_id, 1000, 500)
    rx, tx = store.record_sample(peer.peer_id, 2500, 900)
    assert (rx, tx) == (1500, 400)
    assert store.get_peer(peer.peer_id).quota_used_bytes == 1900  # first sample is the baseline
    assert len(store.samples(peer.peer_id)) == 2


def test_store_migration(tmp_path):
    """A DB created by the old schema still loads with the new columns."""
    import sqlite3
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE peers (id INTEGER PRIMARY KEY, name TEXT, public_key TEXT, "
                 "private_key TEXT, address TEXT, allowed_ips TEXT, endpoint TEXT, "
                 "preshared_key TEXT, persistent_keepalive INTEGER, enabled INTEGER, "
                 "notes TEXT, tags TEXT, created_at TEXT)")
    conn.commit()
    conn.close()
    from wg_manager.store import Store
    store = Store(db)
    assert store.list_peers() == []


# ---------------- sessions / PKCE / email ----------------
def test_pkce_and_session(monkeypatch):
    monkeypatch.setenv("WG_SESSION_SECRET", "test-secret")
    verifier, challenge = auth.new_pkce()
    assert challenge == auth.pkce_challenge(verifier)
    assert challenge != verifier
    session = auth.make_session("alice@example.com")
    assert auth.read_session(session) == "alice@example.com"
    assert auth.read_session(session + "tampered") is None
    assert auth.read_session("garbage") is None


def test_email_allowlist(monkeypatch):
    monkeypatch.delenv("WG_OIDC_ALLOWED_EMAILS", raising=False)
    monkeypatch.setenv("WG_OIDC_ALLOWED_DOMAINS", "example.com, corp.io")
    assert auth.email_allowed("Alice@Example.com")
    assert auth.email_allowed("bob@corp.io")
    assert not auth.email_allowed("eve@other.org")
    monkeypatch.setenv("WG_OIDC_ALLOWED_EMAILS", "specific@example.com")
    assert auth.email_allowed("specific@example.com")
    assert not auth.email_allowed("bob@corp.io")


# ---------------- API: bulk import / export / limits ----------------
def test_api_bulk_import_export(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "bulk.db"))
    monkeypatch.delenv("WG_ADMIN_TOKEN", raising=False)
    import importlib
    import wg_manager.app as appmod
    importlib.reload(appmod)
    c = TestClient(appmod.app)

    rows = [
        {"name": "bob", "allowed_ips": "192.168.1.0/24", "rx_limit_mbps": 10, "quota_gb": 5},
        {"name": "carol", "rx_limit_mbps": "bad"},
    ]
    preview = c.post("/api/peers/import", json={"rows": rows, "dry_run": True})
    assert preview.status_code == 200
    assert preview.json()["would_create"] == 1
    assert preview.json()["rows"][1]["error"] == "invalid numeric field"

    result = c.post("/api/peers/import", json={"rows": rows, "dry_run": False})
    assert result.json()["created"] == ["bob"]
    peers = c.get("/api/peers").json()
    assert peers[0]["rx_limit_mbps"] == 10
    assert peers[0]["address"] == "10.8.0.2/32"

    # CSV import
    csv_text = "name,notes\ndave,csv-imported\n"
    csv_res = c.post("/api/peers/import-csv?dry_run=false", content=csv_text,
                     headers={"Content-Type": "text/plain"})
    assert csv_res.json()["created"] == ["dave"]

    # ZIP export contains server + clients + rules
    zipped = c.get("/api/peers/export")
    assert zipped.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zipped.content)) as z:
        names = z.namelist()
        assert "server/wg0.conf" in names
        assert "server/traffic-rules.sh" in names
        assert any(n.startswith("clients/") for n in names)


def test_api_limits_and_usage(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "limits.db"))
    monkeypatch.delenv("WG_ADMIN_TOKEN", raising=False)
    import importlib
    import wg_manager.app as appmod
    importlib.reload(appmod)
    c = TestClient(appmod.app)

    created = c.post("/api/peers", json={"name": "lim", "quota_gb": 2, "tx_limit_mbps": 8}).json()
    pid = created["id"]
    assert created["quota_gb"] == 2
    updated = c.put(f"/api/peers/{pid}", json={"rx_limit_mbps": 3}).json()
    assert updated["rx_limit_mbps"] == 3
    assert c.get(f"/api/peers/{pid}/usage").json() == []
    assert c.post(f"/api/peers/{pid}/reset-usage").json() == {"ok": True}
    rules = c.get("/api/server/traffic-rules").json()
    assert "3mbit" in rules["up"]
    assert "8mbit" in rules["up"]


def test_auth_config_and_me(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "auth.db"))
    monkeypatch.delenv("WG_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("WG_OIDC_ISSUER", raising=False)
    import importlib
    import wg_manager.app as appmod
    importlib.reload(appmod)
    c = TestClient(appmod.app)
    assert c.get("/api/auth/config").json()["oidc_enabled"] is False
    assert c.get("/api/me").json()["subject"] is None


def test_static_auth_with_token(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "tok.db"))
    monkeypatch.setenv("WG_ADMIN_TOKEN", "secret-token")
    monkeypatch.delenv("WG_OIDC_ISSUER", raising=False)
    import importlib
    import wg_manager.app as appmod
    importlib.reload(appmod)
    c = TestClient(appmod.app)
    assert c.get("/api/peers").status_code == 401
    assert c.get("/api/peers", headers={"Authorization": "Bearer secret-token"}).status_code == 200
    assert c.get("/api/health").status_code == 200  # health always open
