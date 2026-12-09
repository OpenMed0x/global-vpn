"""Encryption primitives for the global-vpn tunnel."""

from __future__ import annotations

import hashlib
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

LENGTH_PREFIX = struct.Struct(">I")
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_FRAME_SIZE = 16 * 1024 * 1024


def derive_key(password: str) -> bytes:
    """Derive a 32-byte symmetric key from a pre-shared password."""
    if not password:
        raise ValueError("password must not be empty")
    return hashlib.sha256(password.encode("utf-8")).digest()


def encrypt_frame(key: bytes, plaintext: bytes) -> bytes:
    """Return a wire frame: [4-byte length][nonce][ciphertext + tag]."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(plaintext) > MAX_FRAME_SIZE:
        raise ValueError("frame too large")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)
    body = nonce + ciphertext
    return LENGTH_PREFIX.pack(len(body)) + body


def decrypt_frame(key: bytes, frame: bytes) -> bytes:
    """Decrypt a complete wire frame, including its length prefix."""
    (length,) = LENGTH_PREFIX.unpack_from(frame)
    body = frame[LENGTH_PREFIX.size : LENGTH_PREFIX.size + length]
    if len(body) != length or length <= NONCE_SIZE + TAG_SIZE:
        raise ValueError("invalid frame length")
    nonce = body[:NONCE_SIZE]
    ciphertext = body[NONCE_SIZE:]
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, None)
