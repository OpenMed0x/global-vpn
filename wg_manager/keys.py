"""WireGuard key generation using Curve25519 (X25519).

WireGuard keys are 32-byte Curve25519 keys, base64 encoded. The `cryptography`
library's X25519 implementation produces compatible keys: a private scalar and
the corresponding public key.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

KEY_BYTES = 32


@dataclass(frozen=True)
class KeyPair:
    private: str
    public: str


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        data = base64.b64decode(text, validate=True)
    except Exception as exc:  # noqa: BLE001 - present a clean error
        raise ValueError("invalid base64 key") from exc
    if len(data) != KEY_BYTES:
        raise ValueError(f"key must decode to {KEY_BYTES} bytes")
    return data


def generate_private_key() -> str:
    """Generate a random 32-byte WireGuard private key (base64)."""
    return _b64(os.urandom(KEY_BYTES))


def public_key(private_key: str) -> str:
    """Derive the WireGuard public key for a private key (base64)."""
    raw_private = _unb64(private_key)
    # WireGuard clamps the private scalar the same way X25519 does.
    private = X25519PrivateKey.from_private_bytes(raw_private)
    raw_public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64(raw_public)


def generate_keypair() -> KeyPair:
    private = generate_private_key()
    return KeyPair(private=private, public=public_key(private))


def generate_preshared_key() -> str:
    """Generate a random preshared key for post-quantum-style defence in depth."""
    return _b64(os.urandom(KEY_BYTES))


def is_valid_public_key(value: str) -> bool:
    try:
        X25519PublicKey.from_public_bytes(_unb64(value))
        return True
    except (ValueError, TypeError):
        return False


def is_valid_private_key(value: str) -> bool:
    try:
        X25519PrivateKey.from_private_bytes(_unb64(value))
        return True
    except (ValueError, TypeError):
        return False
