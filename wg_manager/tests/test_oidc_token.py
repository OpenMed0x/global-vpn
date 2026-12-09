"""Integration test for OIDC ID-token verification with a real RSA signature."""

import base64
import json
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from wg_manager.auth import OIDCConfig, verify_id_token


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64url(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return _b64url(raw)


def test_verify_id_token_real_signature(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    jwks = {
        "keys": [{
            "kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
            "n": _int_b64url(numbers.n), "e": _int_b64url(numbers.e),
        }]
    }
    meta = {"jwks_uri": "https://idp.example.com/jwks", "issuer": "https://idp.example.com"}
    config = OIDCConfig(
        issuer="https://idp.example.com", client_id="wg-client",
        client_secret="secret", redirect_uri="https://vpn.example.com/auth/callback",
    )

    class FakeResponse:
        def __init__(self, data):
            self._data = data

        def json(self):
            return self._data

    monkeypatch.setattr("wg_manager.auth.httpx.get", lambda *a, **k: FakeResponse(jwks))

    header = _b64url(json.dumps({"alg": "RS256", "kid": "test-key"}).encode())
    payload = _b64url(json.dumps({
        "iss": config.issuer, "aud": config.client_id,
        "email": "alice@example.com", "exp": int(time.time()) + 3600,
    }).encode())
    signing_input = f"{header}.{payload}".encode()
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{payload}.{_b64url(signature)}"

    claims = verify_id_token(token, meta, config)
    assert claims["email"] == "alice@example.com"

    # wrong audience must be rejected
    bad_payload = _b64url(json.dumps({
        "iss": config.issuer, "aud": "someone-else",
        "email": "alice@example.com", "exp": int(time.time()) + 3600,
    }).encode())
    bad_sig = key.sign(f"{header}.{bad_payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    bad_token = f"{header}.{bad_payload}.{_b64url(bad_sig)}"
    try:
        verify_id_token(bad_token, meta, config)
    except ValueError as exc:
        assert "audience" in str(exc)
    else:
        raise AssertionError("wrong audience should be rejected")
