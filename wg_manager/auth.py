"""OIDC (authorization code + PKCE) and signed session handling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx


@dataclass
class OIDCConfig:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    scopes: str = "openid email profile"

    @classmethod
    def from_env(cls) -> "OIDCConfig | None":
        issuer = os.environ.get("WG_OIDC_ISSUER", "").rstrip("/")
        client_id = os.environ.get("WG_OIDC_CLIENT_ID", "")
        client_secret = os.environ.get("WG_OIDC_CLIENT_SECRET", "")
        redirect_uri = os.environ.get("WG_OIDC_REDIRECT_URI", "")
        if not all([issuer, client_id, client_secret, redirect_uri]):
            return None
        return cls(
            issuer=issuer,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=os.environ.get("WG_OIDC_SCOPES", "openid email profile"),
        )


def oidc_enabled() -> bool:
    return OIDCConfig.from_env() is not None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def new_pkce() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(32))
    return verifier, pkce_challenge(verifier)


def discovery(config: OIDCConfig) -> dict:
    resp = httpx.get(f"{config.issuer}/.well-known/openid-configuration", timeout=10)
    resp.raise_for_status()
    return resp.json()


def authorization_url(config: OIDCConfig, meta: dict, state: str, code_challenge: str) -> str:
    params = {
        "response_type": "code",
        "client_id": config.client_id,
        "redirect_uri": config.redirect_uri,
        "scope": config.scopes,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{meta['authorization_endpoint']}?{urlencode(params)}"


def exchange_code(config: OIDCConfig, meta: dict, code: str, verifier: str) -> dict:
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": config.redirect_uri,
        "client_id": config.client_id,
        "client_secret": config.client_secret,
        "code_verifier": verifier,
    }
    resp = httpx.post(meta["token_endpoint"], data=data, timeout=10)
    resp.raise_for_status()
    return resp.json()


def jwt_claims_unverified(token: str) -> dict:
    """Decode the payload of a JWT without verifying (used only after signature check)."""
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def verify_id_token(token: str, meta: dict, config: OIDCConfig) -> dict:
    """Verify an ID token's signature (RS256), issuer, audience and expiry."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    header = jwt_claims_unverified_header(token)
    if header.get("alg") != "RS256":
        raise ValueError("unsupported JWT algorithm")
    jwks = httpx.get(meta["jwks_uri"], timeout=10).json()
    key_data = next((k for k in jwks["keys"] if k.get("kid") == header.get("kid")), None)
    if key_data is None:
        raise ValueError("signing key not found in JWKS")

    def b64int(value: str) -> int:
        raw = value + "=" * (-len(value) % 4)
        return int.from_bytes(base64.urlsafe_b64decode(raw), "big")

    public_key = rsa.RSAPublicNumbers(
        e=b64int(key_data["e"]), n=b64int(key_data["n"])
    ).public_key()
    parts = token.split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    signature = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
    # JWKS 'RS256' signatures are PKCS#1 v1.5 over SHA-256.
    public_key.verify(
        signature, signing_input, padding.PKCS1v15(), hashes.SHA256()
    )
    claims = jwt_claims_unverified(token)
    if claims.get("iss") not in (config.issuer, meta.get("issuer")):
        raise ValueError("invalid token issuer")
    if claims.get("aud") != config.client_id:
        raise ValueError("invalid token audience")
    if claims.get("exp", 0) < time.time():
        raise ValueError("token expired")
    return claims


def jwt_claims_unverified_header(token: str) -> dict:
    header = token.split(".")[0]
    header += "=" * (-len(header) % 4)
    return json.loads(base64.urlsafe_b64decode(header))


def email_allowed(email: str) -> bool:
    email = (email or "").lower()
    if not email:
        return False
    allowed = os.environ.get("WG_OIDC_ALLOWED_EMAILS", "").strip()
    domains = [d.strip().lower().lstrip("@") for d in os.environ.get("WG_OIDC_ALLOWED_DOMAINS", "").split(",") if d.strip()]
    if allowed:
        return email in {a.strip().lower() for a in allowed.split(",")}
    if domains:
        return any(email.endswith("@" + d) for d in domains)
    return True  # no restriction configured -> any authenticated identity


# ---- signed sessions -------------------------------------------------
def _session_secret() -> bytes:
    secret = os.environ.get("WG_SESSION_SECRET", "")
    if not secret:
        # Ephemeral secret: sessions invalidate on restart. Production should set this.
        secret = secrets.token_urlsafe(32)
        os.environ["WG_SESSION_SECRET"] = secret
    return secret.encode("utf-8")


def make_session(email: str, ttl_seconds: int = 8 * 3600) -> str:
    payload = {
        "sub": email,
        "exp": int(time.time()) + ttl_seconds,
        "nonce": secrets.token_hex(8),
    }
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url(hmac.new(_session_secret(), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def read_session(token: str) -> str | None:
    try:
        body, sig = token.split(".")
    except ValueError:
        return None
    expected = _b64url(hmac.new(_session_secret(), body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except Exception:  # noqa: BLE001
        return None
    if payload.get("exp", 0) < time.time():
        return None
    return payload.get("sub")
