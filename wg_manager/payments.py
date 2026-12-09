"""Payment gateways for subscription checkout.

Design goals:
  * One provider-agnostic interface used by the API layer.
  * All signature / verification logic in pure functions (unit-testable with
    locally generated keys, no network).
  * Real HTTP calls only happen when the corresponding env config is present.
  * A Mock provider is always available so the full flow runs in a sandbox.

Providers: stripe (USD), alipay (CNY), wechat (CNY), mock (any).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

from .billing import Plan

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass
class StripeConfig:
    secret_key: str
    webhook_secret: str
    success_url: str = "http://127.0.0.1:9000/billing?paid=1"
    cancel_url: str = "http://127.0.0.1:9000/billing?canceled=1"

    @classmethod
    def from_env(cls) -> "StripeConfig | None":
        sk = _env("WG_STRIPE_SECRET_KEY")
        if not sk:
            return None
        return cls(sk, _env("WG_STRIPE_WEBHOOK_SECRET"),
                   _env("WG_STRIPE_SUCCESS_URL", cls.success_url),
                   _env("WG_STRIPE_CANCEL_URL", cls.cancel_url))


@dataclass
class AlipayConfig:
    app_id: str
    private_key: str
    public_key: str
    notify_url: str
    return_url: str = ""
    gateway: str = "https://openapi.alipay.com/gateway.do"

    @classmethod
    def from_env(cls) -> "AlipayConfig | None":
        app_id = _env("WG_ALIPAY_APP_ID")
        private = _env("WG_ALIPAY_PRIVATE_KEY")
        if not (app_id and private):
            return None
        gw = _env("WG_ALIPAY_GATEWAY", cls.gateway)
        return cls(app_id, private, _env("WG_ALIPAY_PUBLIC_KEY"),
                   _env("WG_ALIPAY_NOTIFY_URL"), _env("WG_ALIPAY_RETURN_URL"), gw)


@dataclass
class WechatConfig:
    mch_id: str
    app_id: str
    serial_no: str
    private_key: str
    api_v3_key: str
    platform_public_key: str = ""
    notify_url: str = ""

    @classmethod
    def from_env(cls) -> "WechatConfig | None":
        mch = _env("WG_WECHAT_MCH_ID")
        serial = _env("WG_WECHAT_SERIAL_NO")
        private = _env("WG_WECHAT_PRIVATE_KEY")
        if not (mch and serial and private):
            return None
        return cls(mch, _env("WG_WECHAT_APP_ID"), serial, private,
                   _env("WG_WECHAT_API_V3_KEY"),
                   _env("WG_WECHAT_PLATFORM_PUBLIC_KEY"), _env("WG_WECHAT_NOTIFY_URL"))


def _mock_secret() -> str:
    secret = _env("WG_PAYMENT_MOCK_SECRET")
    if not secret:
        secret = secrets.token_urlsafe(32)
        os.environ["WG_PAYMENT_MOCK_SECRET"] = secret
    return secret


def available_providers() -> dict[str, bool]:
    return {
        "mock": True,
        "stripe": StripeConfig.from_env() is not None,
        "alipay": AlipayConfig.from_env() is not None,
        "wechat": WechatConfig.from_env() is not None,
    }


# ---------------------------------------------------------------------------
# Checkout result shared across providers
# ---------------------------------------------------------------------------
@dataclass
class Checkout:
    provider: str
    external_id: str
    checkout_url: str = ""
    qr_uri: str = ""
    status: str = "pending"


@dataclass
class PaymentEvent:
    """Normalised webhook event returned by ``verify_webhook``."""
    provider: str
    external_id: str
    status: str          # paid | failed | unknown
    raw: dict


# ---------------------------------------------------------------------------
# Pure crypto helpers (no network) — unit-testable
# ---------------------------------------------------------------------------
def stripe_verify_signature(payload: bytes, sig_header: str, secret: str,
                            tolerance: int = 300) -> bool:
    """Verify Stripe-Signature: t=<ts>,v1=<hex hmac sha256>."""
    parts: dict[str, list[str]] = {}
    for chunk in sig_header.split(","):
        if "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        parts.setdefault(k.strip(), []).append(v.strip())
    if "t" not in parts or "v1" not in parts:
        return False
    ts = parts["t"][0]
    try:
        if abs(int(ts) - int(time.time())) > tolerance:
            return False
    except ValueError:
        return False
    signed = ts.encode() + b"." + payload
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in parts["v1"])


def alipay_sign(params: dict, private_key_pem: str) -> str:
    """RSA2 (SHA256withRSA) sign over sorted ``k=v`` pairs, base64 encoded."""
    key = load_pem_private_key(private_key_pem.encode(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Alipay private key must be RSA")
    message = "&".join(f"{k}={v}" for k, v in sorted(params.items()) if v != "").encode()
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(signature).decode()


def alipay_verify(params: dict, signature: str, public_key_pem: str) -> bool:
    if not public_key_pem:
        return False
    payload = dict(params)
    payload.pop("sign", None)
    payload.pop("sign_type", None)
    message = "&".join(f"{k}={v}" for k, v in sorted(payload.items()) if v != "").encode()
    try:
        key = load_pem_public_key(public_key_pem.encode())
        if not isinstance(key, rsa.RSAPublicKey):
            return False
        key.verify(base64.b64decode(signature), message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:  # noqa: BLE001 - malformed key/signature
        return False


def _wechat_sign_string(method: str, url_path: str, timestamp: str,
                        nonce: str, body: str) -> str:
    return f"{method}\n{url_path}\n{timestamp}\n{nonce}\n{body}\n"


def wechat_authorization(method: str, url_path: str, body: str,
                         mch_id: str, serial_no: str, private_key_pem: str) -> str:
    """Build WECHATPAY2-SHA256-RSA2048 Authorization header (v3)."""
    key = load_pem_private_key(private_key_pem.encode(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("WeChat private key must be RSA")
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    message = _wechat_sign_string(method, url_path, timestamp, nonce, body)
    signature = base64.b64encode(
        key.sign(message.encode(), padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    return (f'WECHATPAY2-SHA256-RSA2048 mchid="{mch_id}",'
            f'nonce_str="{nonce}",signature="{signature}",'
            f'timestamp="{timestamp}",serial_no="{serial_no}"')


def wechat_verify_notification(headers: dict, body: str,
                               platform_public_key_pem: str) -> bool:
    if not platform_public_key_pem:
        return False
    lowered = {k.lower(): v for k, v in headers.items()}
    timestamp = lowered.get("wechatpay-timestamp", "")
    nonce = lowered.get("wechatpay-nonce", "")
    signature = lowered.get("wechatpay-signature", "")
    if not all([timestamp, nonce, signature]):
        return False
    message = f"{timestamp}\n{nonce}\n{body}\n".encode()
    try:
        key = load_pem_public_key(platform_public_key_pem.encode())
        if not isinstance(key, rsa.RSAPublicKey):
            return False
        key.verify(base64.b64decode(signature), message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:  # noqa: BLE001
        return False


def wechat_decrypt_resource(resource: dict, api_v3_key: str) -> dict:
    """AES-256-GCM decrypt a WeChat Pay v3 notification resource."""
    if len(api_v3_key) != 32:
        raise ValueError("API v3 key must be exactly 32 bytes")
    nonce = resource["nonce"].encode()
    ciphertext = base64.b64decode(resource["ciphertext"])
    associated = resource["associated_data"].encode()
    plaintext = AESGCM(api_v3_key.encode()).decrypt(nonce, ciphertext, associated)
    return json.loads(plaintext)


def _qr(uri: str) -> str:
    from .qr import qr_data_uri
    return qr_data_uri(uri)


# ---------------------------------------------------------------------------
# Provider implementations
# ---------------------------------------------------------------------------
class MockProvider:
    """Local sandbox. Checkout URL points at our own confirm endpoint."""
    name = "mock"

    def create_checkout(self, payment: dict, plan: Plan, base_url: str = "") -> Checkout:
        token_source = f"{payment['id']}|{_mock_secret()}"
        token = hashlib.sha256(token_source.encode()).hexdigest()
        path = f"/api/billing/pay/mock/{payment['id']}?token={token}"
        url = path if not base_url else base_url.rstrip("/") + path
        return Checkout(self.name, str(payment["id"]), url, _qr(url))

    def verify_webhook(self, payload: bytes, headers: dict) -> PaymentEvent:
        raise NotImplementedError("mock payments are confirmed via the local confirm endpoint")

    def confirm(self, payment_id: int, token: str) -> bool:
        source = f"{payment_id}|{_mock_secret()}"
        return hmac.compare_digest(token, hashlib.sha256(source.encode()).hexdigest())


class StripeProvider:
    name = "stripe"

    def __init__(self, cfg: StripeConfig):
        self.cfg = cfg

    def create_checkout(self, payment: dict, plan: Plan, base_url: str = "") -> Checkout:
        data = {
            "mode": "payment",
            "line_items[0][price_data][currency]": payment["currency"].lower(),
            "line_items[0][price_data][product_data][name]": f"{plan.name} ({plan.code})",
            "line_items[0][price_data][unit_amount]": str(payment["amount_minor"]),
            "line_items[0][quantity]": "1",
            "success_url": self.cfg.success_url + "&session_id={CHECKOUT_SESSION_ID}",
            "cancel_url": self.cfg.cancel_url,
            "client_reference_id": str(payment["id"]),
            "metadata[payment_id]": str(payment["id"]),
        }
        resp = httpx.post(
            "https://api.stripe.com/v1/checkout/sessions",
            data=data,
            auth=(self.cfg.secret_key, ""),
            timeout=20,
        )
        resp.raise_for_status()
        obj = resp.json()
        return Checkout(self.name, obj["id"], obj.get("url", ""), _qr(obj.get("url", "")))

    def verify_webhook(self, payload: bytes, headers: dict) -> PaymentEvent:
        # Starlette lowercases header names; accept either casing.
        sig = next((v for k, v in headers.items() if k.lower() == "stripe-signature"), "")
        if not stripe_verify_signature(payload, sig, self.cfg.webhook_secret):
            raise ValueError("invalid Stripe signature")
        obj = json.loads(payload)
        event_type = obj.get("type", "")
        session = obj.get("data", {}).get("object", {}) or {}
        status = "paid" if event_type == "checkout.session.completed" and \
            session.get("payment_status") == "paid" else "unknown"
        return PaymentEvent(self.name, session.get("id", ""), status, obj)


class AlipayProvider:
    name = "alipay"

    def __init__(self, cfg: AlipayConfig):
        self.cfg = cfg

    def create_checkout(self, payment: dict, plan: Plan, base_url: str = "") -> Checkout:
        biz = {
            "out_trade_no": f"gv-{payment['id']}-{secrets.token_hex(4)}",
            "total_amount": f"{payment['amount_minor'] / 100:.2f}",
            "subject": f"global-vpn {plan.name}",
            "product_code": "FAST_INSTANT_TRADE_PAY",
        }
        params = {
            "app_id": self.cfg.app_id,
            "method": "alipay.trade.page.pay",
            "format": "JSON",
            "charset": "utf-8",
            "sign_type": "RSA2",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "version": "1.0",
            "notify_url": self.cfg.notify_url,
            "return_url": self.cfg.return_url,
            "biz_content": json.dumps(biz, ensure_ascii=False, separators=(",", ":")),
        }
        params["sign"] = alipay_sign(params, self.cfg.private_key)
        url = self.cfg.gateway + "?" + urllib.parse.urlencode(params)
        return Checkout(self.name, biz["out_trade_no"], url, _qr(url))

    def verify_webhook(self, payload: bytes, headers: dict) -> PaymentEvent:
        form = urllib.parse.parse_qs(payload.decode())
        params = {k: v[0] for k, v in form.items()}
        sign = params.get("sign", "")
        if not alipay_verify(params, sign, self.cfg.public_key):
            raise ValueError("invalid Alipay signature")
        trade_status = params.get("trade_status", "")
        status = "paid" if trade_status in ("TRADE_SUCCESS", "TRADE_FINISHED") else "unknown"
        return PaymentEvent(self.name, params.get("out_trade_no", ""), status, params)


class WechatProvider:
    name = "wechat"

    def __init__(self, cfg: WechatConfig):
        self.cfg = cfg

    def create_checkout(self, payment: dict, plan: Plan, base_url: str = "") -> Checkout:
        out_trade_no = f"gv-{payment['id']}-{secrets.token_hex(4)}"
        path = "/v3/pay/transactions/native"
        body_obj = {
            "appid": self.cfg.app_id,
            "mchid": self.cfg.mch_id,
            "description": f"global-vpn {plan.name}",
            "out_trade_no": out_trade_no,
            "notify_url": self.cfg.notify_url,
            "amount": {"total": payment["amount_minor"], "currency": "CNY"},
        }
        body = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":"))
        auth = wechat_authorization("POST", path, body, self.cfg.mch_id,
                                    self.cfg.serial_no, self.cfg.private_key)
        resp = httpx.post(
            "https://api.mch.weixin.qq.com" + path,
            content=body.encode(),
            headers={"Authorization": auth, "Content-Type": "application/json",
                     "Accept": "application/json"},
            timeout=20,
        )
        resp.raise_for_status()
        code_url = resp.json().get("code_url", "")
        return Checkout(self.name, out_trade_no, code_url, _qr(code_url))

    def verify_webhook(self, payload: bytes, headers: dict) -> PaymentEvent:
        body = payload.decode()
        if not wechat_verify_notification(headers, body, self.cfg.platform_public_key):
            raise ValueError("invalid WeChat signature")
        obj = json.loads(body)
        resource = wechat_decrypt_resource(obj["resource"], self.cfg.api_v3_key)
        out_trade_no = resource.get("out_trade_no", "")
        state = resource.get("trade_state", "")
        status = "paid" if state == "SUCCESS" else "unknown"
        return PaymentEvent(self.name, out_trade_no, status, resource)


def get_provider(name: str):
    """Return an enabled provider instance, or None if not configured."""
    if name == "mock":
        return MockProvider()
    if name == "stripe":
        cfg = StripeConfig.from_env()
        return StripeProvider(cfg) if cfg else None
    if name == "alipay":
        cfg = AlipayConfig.from_env()
        return AlipayProvider(cfg) if cfg else None
    if name == "wechat":
        cfg = WechatConfig.from_env()
        return WechatProvider(cfg) if cfg else None
    return None


def default_currency(provider: str) -> str:
    return "USD" if provider == "stripe" else "CNY"


def expiry_from_now(days: int) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    end = now + timedelta(days=days)
    return (now.strftime("%Y-%m-%d %H:%M:%S"), end.strftime("%Y-%m-%d %H:%M:%S"))
