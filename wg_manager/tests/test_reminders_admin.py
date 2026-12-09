"""Tests for expiry email reminders and admin (free-use) customers."""

import importlib
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from wg_manager import mailer as M
from wg_manager.config import Peer
from wg_manager.keys import generate_keypair


def _fresh(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "rem.db"))
    monkeypatch.delenv("WG_ADMIN_TOKEN", raising=False)
    import wg_manager.app as appmod
    importlib.reload(appmod)
    return TestClient(appmod.app), appmod


def _expiry_in(days: int, hours: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )


# ---------------- mailer unit ----------------
def test_reminder_days_and_format(monkeypatch):
    monkeypatch.setenv("WG_EXPIRY_REMIND_DAYS", "7,3,1,7,bad,900")
    days = M.reminder_days()
    assert days == [7, 3, 1]
    monkeypatch.delenv("WG_EXPIRY_REMIND_DAYS")
    assert M.reminder_days() == [7, 3, 1]

    subject, text, html = M.render_reminder("Alice", "2026-12-31 00:00:00", 7)
    assert "7 天后" in subject and "2026-12-31" in text
    assert "<html" not in html and "<div" in html
    assert "Alice" in text and "Alice" in html


def test_days_until(monkeypatch):
    assert M.days_until(_expiry_in(7)) in (6, 7)
    assert M.days_until(_expiry_in(1)) in (0, 1)
    assert M.days_until("invalid") == 0


def test_mailer_backends(monkeypatch):
    sink = []
    m = M.Mailer(config=M.SMTPConfig(), sink=sink)
    r = m.send("a@b.com", "hi", "body")
    assert r.ok and r.backend == "memory" and len(sink) == 1

    # no SMTP -> log backend, still ok
    monkeypatch.delenv("WG_SMTP_HOST", raising=False)
    cfg = M.SMTPConfig.from_env()
    assert not cfg.configured
    m2 = M.Mailer(config=cfg)
    r2 = m2.send("a@b.com", "hi", "body")
    assert r2.ok and r2.backend == "log"


# ---------------- reminder scan ----------------
def test_expiry_reminders_scan_and_dedup(monkeypatch, tmp_path):
    c, appmod = _fresh(monkeypatch, tmp_path)
    monkeypatch.setenv("WG_EXPIRY_REMIND_DAYS", "7,3,1")
    sink = []
    appmod.mailer = M.Mailer(config=M.SMTPConfig(), sink=sink)
    importlib.reload  # ensure app uses patched module attrs below

    cid = appmod.store.add_customer("remind@example.com", "Bob")["id"]
    sub = appmod.store.add_subscription(cid, "yearly", "2026-01-01 00:00:00", _expiry_in(7, 1))
    sent = appmod._send_expiry_reminders()
    assert sent == 1 and len(sink) == 1
    assert sink[0].to == "remind@example.com" and "7" in sink[0].subject

    # second scan must not resend (dedup)
    assert appmod._send_expiry_reminders() == 0
    assert len(sink) == 1
    reminders = appmod.store.list_reminders()
    assert len(reminders) == 1 and reminders[0]["days_before"] == 7

    # admin customers never get reminders
    c2, appmod = _fresh(monkeypatch, tmp_path / "b")
    monkeypatch.setenv("WG_EXPIRY_REMIND_DAYS", "7,3,1")
    sink2 = []
    appmod.mailer = M.Mailer(config=M.SMTPConfig(), sink=sink2)
    aid = appmod.store.add_customer("admin2@example.com", "Admin", is_admin=True)["id"]
    appmod.store.add_subscription(aid, "yearly", "2026-01-01 00:00:00", _expiry_in(7, 1))
    assert appmod._send_expiry_reminders() == 0 and len(sink2) == 0


def test_reminder_apis(monkeypatch, tmp_path):
    c, appmod = _fresh(monkeypatch, tmp_path)
    cfg = c.get("/api/billing/reminder-config")
    assert cfg.status_code == 200
    assert cfg.json()["backend"] in ("log", "smtp")
    assert cfg.json()["days"] == [7, 3, 1]

    bad = c.post("/api/billing/reminders/test?email=nope")
    assert bad.status_code == 400
    ok = c.post("/api/billing/reminders/test?email=a@example.com")
    assert ok.status_code == 200 and ok.json()["ok"] is True

    scan = c.post("/api/billing/reminders/scan")
    assert scan.status_code == 200 and "sent" in scan.json()
    assert c.get("/api/billing/reminders").status_code == 200


# ---------------- admin free use ----------------
def _peer(name):
    kp = generate_keypair()
    return Peer(name=name, public_key=kp.public, private_key=kp.private, address="")


def test_admin_customer_free_peer(monkeypatch, tmp_path):
    c, appmod = _fresh(monkeypatch, tmp_path)
    aid = appmod.store.add_customer("boss@example.com", "Boss", is_admin=True)["id"]

    # admin can create peer without any subscription
    r = c.post("/api/peers", json={"name": "boss-mac", "customer_id": aid})
    assert r.status_code == 200, r.text
    assert r.json()["customer_id"] == aid

    # many peers beyond plan limit still allowed for admin
    for i in range(12):
        rr = c.post("/api/peers", json={"name": f"boss-{i}", "customer_id": aid})
        assert rr.status_code == 200, rr.text

    # normal customer still requires subscription
    nid = appmod.store.add_customer("normal@example.com", "Normal")["id"]
    r2 = c.post("/api/peers", json={"name": "normal-mac", "customer_id": nid})
    assert r2.status_code == 402 and "subscription" in r2.json()["detail"]


def test_admin_toggle_and_expiry_exemption(monkeypatch, tmp_path):
    c, appmod = _fresh(monkeypatch, tmp_path)
    cid = appmod.store.add_customer("switch@example.com", "Switch")["id"]

    r = c.post(f"/api/customers/{cid}/admin")
    assert r.status_code == 200 and r.json()["is_admin"] == 1

    # admin peer survives subscription expiry
    peer = appmod.store.add_peer(Peer(
        name="admin-exp", public_key=generate_keypair().public,
        private_key=generate_keypair().private, address="10.9.0.5/32", customer_id=cid,
    ))
    appmod.store.add_subscription(cid, "yearly", "2020-01-01 00:00:00", "2021-01-01 00:00:00")
    appmod._enforce_subscriptions()
    assert appmod.store.get_peer(peer.peer_id).enabled is True

    # revoke -> now subject to enforcement
    r = c.post(f"/api/customers/{cid}/admin?is_admin=false")
    assert r.status_code == 200 and r.json()["is_admin"] == 0
    appmod.store.add_subscription(cid, "yearly", "2020-01-01 00:00:00", "2021-01-01 00:00:00")
    appmod._enforce_subscriptions()
    assert appmod.store.get_peer(peer.peer_id).enabled is False


def test_customer_list_shows_admin(monkeypatch, tmp_path):
    c, appmod = _fresh(monkeypatch, tmp_path)
    appmod.store.add_customer("a@example.com", is_admin=True)
    appmod.store.add_customer("b@example.com")
    rows = c.get("/api/customers").json()
    by_email = {r["email"]: r for r in rows}
    assert by_email["a@example.com"]["is_admin"] == 1
    assert by_email["b@example.com"]["is_admin"] == 0
