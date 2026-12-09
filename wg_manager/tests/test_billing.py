"""Tests for subscriptions, payments, gateways and entitlement enforcement."""

import base64
import hashlib
import hmac
import importlib
import io
import json
import time
import zipfile

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from wg_manager import billing, payments


def _rsa_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return key, priv, pub


# ---------------- pricing ----------------
def test_plan_pricing(monkeypatch):
    monkeypatch.delenv("WG_PLAN_CNY_YEAR_MINOR", raising=False)
    monkeypatch.delenv("WG_PLAN_USD_YEAR_MINOR", raising=False)
    p = billing.get_plan()
    assert p.cny_minor == 20000 and p.usd_minor == 2900
    assert p.amount_minor("CNY") == 20000
    assert p.amount_minor("USD") == 2900
    view = billing.plan_view(p)
    assert view["cny"]["amount"] == 200.0
    monkeypatch.setenv("WG_PLAN_CNY_YEAR_MINOR", "15000")
    assert billing.get_plan().cny_minor == 15000


# ---------------- gateway crypto ----------------
def test_alipay_sign_verify():
    _, priv, pub = _rsa_keys()
    params = {"app_id": "x", "total_amount": "200.00", "method": "alipay.trade.page.pay"}
    sig = payments.alipay_sign(params, priv)
    assert payments.alipay_verify(params, sig, pub)
    assert not payments.alipay_verify(params, sig[:-3] + "AAA", pub)
    assert not payments.alipay_verify(params, sig, "")


def test_wechat_auth_and_notification():
    key, priv, pub = _rsa_keys()
    auth = payments.wechat_authorization("POST", "/v3/pay/transactions/native", "{}",
                                         "mch", "serial", priv)
    assert auth.startswith("WECHATPAY2-SHA256-RSA2048")
    ts, nonce, body = str(int(time.time())), "abc", '{"resource":{}}'
    msg = f"{ts}\n{nonce}\n{body}\n".encode()
    sig = base64.b64encode(key.sign(msg, padding.PKCS1v15(), hashes.SHA256())).decode()
    hdrs = {"Wechatpay-Timestamp": ts, "Wechatpay-Nonce": nonce, "Wechatpay-Signature": sig}
    assert payments.wechat_verify_notification(hdrs, body, pub)
    assert not payments.wechat_verify_notification(hdrs, body, "")
    api_key = "0123456789abcdef0123456789abcdef"
    n, ad = b"123456789012", b"transaction"
    ct = AESGCM(api_key.encode()).encrypt(
        n, json.dumps({"out_trade_no": "gv-1", "trade_state": "SUCCESS"}).encode(), ad)
    resource = {"nonce": n.decode(), "associated_data": ad.decode(),
                "ciphertext": base64.b64encode(ct).decode()}
    assert payments.wechat_decrypt_resource(resource, api_key)["trade_state"] == "SUCCESS"


def test_stripe_hmac():
    payload = b'{"type":"checkout.session.completed"}'
    secret = "whsec_test"
    ts = str(int(time.time()))
    sig = hmac.new(secret.encode(), ts.encode() + b"." + payload, hashlib.sha256).hexdigest()
    hdr = f"t={ts},v1={sig}"
    assert payments.stripe_verify_signature(payload, hdr, secret)
    assert not payments.stripe_verify_signature(payload, hdr, "wrong")
    assert not payments.stripe_verify_signature(b"{}", f"t={ts},v1={sig}", secret)


# ---------------- API: full subscription lifecycle ----------------
def _fresh_client(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "billing.db"))
    monkeypatch.delenv("WG_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("WG_PAYMENT_MOCK_SECRET", raising=False)
    import wg_manager.app as appmod
    importlib.reload(appmod)
    return TestClient(appmod.app), appmod


def test_billing_lifecycle_mock(monkeypatch, tmp_path):
    c, appmod = _fresh_client(monkeypatch, tmp_path)

    # plans & providers
    plan = c.get("/api/billing/plan").json()
    assert plan["cny"]["amount"] == 200.0
    prov = c.get("/api/billing/providers").json()
    assert any(p["name"] == "mock" and p["enabled"] for p in prov["providers"])

    # create customer
    cust = c.post("/api/customers", json={"email": "alice@example.com", "name": "Alice"}).json()
    cid = cust["id"]
    assert c.post("/api/customers", json={"email": "alice@example.com"}).status_code == 400

    # no subscription yet -> cannot assign a peer
    denied = c.post("/api/peers", json={"name": "no-sub", "customer_id": cid})
    assert denied.status_code == 402

    # checkout via mock
    checkout = c.post("/api/billing/checkout", json={"customer_id": cid, "provider": "mock"}).json()
    assert checkout["status"] == "pending" and checkout["currency"] == "CNY"
    assert checkout["amount"] == 200.0
    assert "/api/billing/pay/mock/" in checkout["checkout_url"]
    assert checkout["qr_uri"].startswith("data:image/svg+xml;base64,")
    pid = checkout["payment_id"]

    # confirm sandbox payment (follow form POST on checkout page)
    from urllib.parse import urlparse
    checkout_path = checkout["checkout_url"]
    if checkout_path.startswith("http"):
        parsed = urlparse(checkout_path)
        checkout_path = parsed.path + "?" + parsed.query
    page = c.get(checkout_path)
    assert page.status_code == 200 and "确认支付" in page.text
    token = checkout_path.split("token=")[1]
    confirmed = c.post(f"/api/billing/pay/mock/{pid}?token={token}")
    assert confirmed.status_code == 200 and "支付成功" in confirmed.text

    # subscription activated, payment recorded, revenue updated
    sub = appmod.store.active_subscription(cid)
    assert sub and sub["status"] == "active"
    assert appmod.store.get_payment(pid)["status"] == "paid"
    rev = c.get("/api/billing/revenue").json()
    assert rev["by_currency"]["CNY"]["minor"] == 20000
    assert c.get("/api/customers").json()[0]["subscription_status"] == "active"

    # now peer assignment allowed
    ok = c.post("/api/peers", json={"name": "alice-phone", "customer_id": cid})
    assert ok.status_code == 200 and ok.json()["customer_id"] == cid

    # peer limit enforcement
    plan = billing.get_plan()
    for i in range(1, plan.peer_limit):
        assert c.post("/api/peers", json={"name": f"p{i}", "customer_id": cid}).status_code == 200
    assert c.post("/api/peers", json={"name": "over", "customer_id": cid}).status_code == 402

    # cancel then cannot add
    c.post(f"/api/subscriptions/{sub['id']}/cancel")
    assert c.post("/api/peers", json={"name": "after-cancel", "customer_id": cid}).status_code == 402


def test_manual_grant_and_expiry(monkeypatch, tmp_path):
    c, appmod = _fresh_client(monkeypatch, tmp_path)
    cid = c.post("/api/customers", json={"email": "bob@example.com"}).json()["id"]
    # grant expired-by-date subscription, then run expiry enforcement
    sub = appmod.store.add_subscription(cid, "yearly", "2020-01-01 00:00:00", "2021-01-01 00:00:00")
    peer = c.post("/api/peers", json={"name": "unassigned"}).json()  # unassigned unaffected
    owned = appmod.store.add_peer(__import__("wg_manager.config", fromlist=["Peer"]).Peer(
        name="owned", public_key=__import__("wg_manager.keys", fromlist=["generate_keypair"]).generate_keypair().public,
        private_key=__import__("wg_manager.keys", fromlist=["generate_keypair"]).generate_keypair().private,
        address="10.8.0.3/32", customer_id=cid))
    appmod._enforce_subscriptions()
    assert appmod.store.get_subscription(sub["id"])["status"] == "expired"
    assert appmod.store.get_peer(owned.peer_id).enabled is False
    assert c.get(f"/api/peers/{peer['id']}").json()["enabled"] is True

    # manual grant re-enables ability
    c.post(f"/api/subscriptions/grant?customer_id={cid}")
    assert appmod.store.active_subscription(cid)["status"] == "active"


def test_webhook_signature_and_idempotency(monkeypatch, tmp_path):
    c, appmod = _fresh_client(monkeypatch, tmp_path)
    monkeypatch.setenv("WG_STRIPE_SECRET_KEY", "sk_test")
    monkeypatch.setenv("WG_STRIPE_WEBHOOK_SECRET", "whsec_x")
    importlib.reload(appmod)
    c = TestClient(appmod.app)

    cid = c.post("/api/customers", json={"email": "wire@example.com"}).json()["id"]
    payment = appmod.store.add_payment(cid, "yearly", "USD", 2900, "stripe",
                                       external_id="cs_test_123")
    # bad signature rejected
    bad = c.post("/api/billing/webhook/stripe", content=b'{}',
                 headers={"Stripe-Signature": "t=0,v1=bad"})
    assert bad.status_code == 400

    payload = json.dumps({"type": "checkout.session.completed",
                          "data": {"object": {"id": "cs_test_123", "payment_status": "paid"}}}).encode()
    ts = str(int(time.time()))
    sig = hmac.new(b"whsec_x", ts.encode() + b"." + payload, hashlib.sha256).hexdigest()
    hdr = {"Stripe-Signature": f"t={ts},v1={sig}"}
    assert c.post("/api/billing/webhook/stripe", content=payload, headers=hdr).status_code == 200
    assert appmod.store.get_payment(payment["id"])["status"] == "paid"
    assert appmod.store.active_subscription(cid)
    # idempotent: second webhook must not create a second subscription
    c.post("/api/billing/webhook/stripe", content=payload, headers=hdr)
    subs = [s for s in appmod.store.list_subscriptions() if s["customer_id"] == cid]
    assert len(subs) == 1


def test_zip_export_still_works(monkeypatch, tmp_path):
    c, _ = _fresh_client(monkeypatch, tmp_path)
    zipped = c.get("/api/peers/export")
    with zipfile.ZipFile(io.BytesIO(zipped.content)) as z:
        assert "server/wg0.conf" in z.namelist()
